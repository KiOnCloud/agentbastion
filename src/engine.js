'use strict';

const fs = require('fs');
const path = require('path');
const { appendJsonl, readJson, writeJsonAtomic, severityRank, maxSeverity } = require('./util');
const { homeFile } = require('./home');
const { loadConfig } = require('./config');
const { treeDigest } = require('./digest');
const { verifyAttestation } = require('./identity');
const { loadRevocations, checkRevoked } = require('./revocation');
const { findTrust, findingId } = require('./trust');
const { scanSkill, SCANNER_REVISION } = require('./static-scan');
const { runSemantic } = require('./semantic');
const { getCached, putCached } = require('./cache');
const { loadMode, decide, MODES } = require('./policy');
const { listInstalledSkills } = require('./resolve');

const ENFORCING_MODE = 'strict';

// Risk from the static scan, the trust tier and the Jev answer.
//  - A static HIGH or CRITICAL finding is never lowered by anything.
//  - Trust (T0/T1/T2) stands in for Jev: without static HIGH it gives LOW,
//    or keeps a MEDIUM finding as MEDIUM.
//  - Jev can raise the risk; it proves LOW only when it and the static scan
//    saw the whole package.
//  - With neither trust nor a Jev answer, the result is UNKNOWN, never LOW.
function computeRisk({ staticMax, staticComplete, tier, semantic }) {
  const staticHigh = staticMax && severityRank(staticMax) >= severityRank('HIGH');
  if (staticHigh) {
    return semantic && semantic.status === 'ok' ? maxSeverity(staticMax, semantic.risk) : staticMax;
  }
  if (tier) {
    if (!staticComplete) return 'UNKNOWN';
    return staticMax === 'MEDIUM' ? 'MEDIUM' : 'LOW';
  }
  if (semantic && semantic.status === 'ok') {
    const risk = maxSeverity(staticMax === 'MEDIUM' ? 'MEDIUM' : 'LOW', semantic.risk);
    if (risk === 'LOW' && (!semantic.complete || !staticComplete)) return 'UNKNOWN';
    return risk;
  }
  return 'UNKNOWN';
}

function staticAssessment(root, digestInfo, refresh) {
  const key = { kind: 'static', digest: digestInfo.digest, revision: SCANNER_REVISION };
  if (!refresh) {
    const hit = getCached(key);
    if (hit) return { ...hit, cached: true };
  }
  const result = scanSkill(root, digestInfo.entries);
  putCached(key, result);
  return { ...result, cached: false };
}

function semanticAssessment({ config, root, skill, digestInfo, staticResult, refresh, cacheOnly }) {
  if (!config.semantic.enabled) return { status: 'disabled' };
  const key = {
    kind: 'semantic',
    digest: digestInfo.digest,
    revision: SCANNER_REVISION,
    provider: config.semantic.command,
    max_excerpt_bytes: config.semantic.max_excerpt_bytes,
  };
  if (!refresh) {
    const hit = getCached(key);
    if (hit) return { ...hit, cached: true };
  }
  if (cacheOnly) return { status: 'skipped', reason: 'no cached assessment yet; Jev runs when the skill is used' };
  const result = runSemantic({ config, root, skill, digest: digestInfo.digest, entries: digestInfo.entries, staticResult });
  // Only complete answers are cached, so a failed run is retried next time.
  if (result.status === 'ok') putCached(key, result);
  return { ...result, cached: false };
}

function recordEvent(result, source) {
  try {
    appendJsonl(homeFile('events.jsonl'), {
      at: new Date().toISOString(),
      source,
      skill: result.skill,
      dir: result.dir,
      digest: result.digest || null,
      tier: result.tier || null,
      risk: result.risk,
      mode: result.mode,
      decision: result.decision,
    });
  } catch {
    // Logging must never change a decision.
  }
}

function loadState() {
  try {
    const data = readJson(homeFile('state.json'), null);
    if (data && typeof data.skills === 'object') return data;
  } catch {
    // A corrupt state file is rebuilt by the next audit.
  }
  return { skills: {} };
}

function saveStateEntries(results, { replace = false } = {}) {
  const state = replace ? { skills: {} } : loadState();
  for (const r of results) {
    state.skills[r.dir] = {
      name: r.skill,
      paths: [...new Set([r.dir, r.path].filter(Boolean))],
      digest: r.digest || null,
      decision: r.decision,
      risk: r.risk,
      at: new Date().toISOString(),
    };
  }
  state.updated_at = new Date().toISOString();
  try {
    writeJsonAtomic(homeFile('state.json'), state);
  } catch {
    // State is a convenience for later hooks; failing to write it is not fatal.
  }
  return state;
}

// The whole flow from the diagram for one skill directory:
// verify identity and content hash, check revocation, decide trust, run the
// security engine (static, plus Jev when untrusted), then local policy.
async function evaluateSkill(dir, opts = {}) {
  const now = opts.now || new Date();
  const { config, error: configError } = opts.configOverride ? { config: opts.configOverride, error: null } : loadConfig();
  const stored = loadMode();
  let mode = opts.mode && MODES.includes(opts.mode) ? opts.mode : stored.mode;
  const result = {
    skill: opts.name || path.basename(dir),
    dir,
    path: opts.path || null,
    mode,
    reasons: [],
    warnings: [],
  };
  for (const err of [configError, stored.error]) {
    if (err) {
      result.warnings.push(`${err}; running in strict mode`);
      mode = ENFORCING_MODE;
      result.mode = mode;
    }
  }

  // record: true (default), false, or 'flagged' to log only REVIEW and BLOCK.
  const finish = () => {
    const record = opts.record === undefined ? true : opts.record;
    if (record === true || (record === 'flagged' && result.decision !== 'ALLOW')) {
      recordEvent(result, opts.source || 'cli');
    }
    return result;
  };

  let root;
  try {
    root = fs.realpathSync(dir);
    result.dir = root;
  } catch (err) {
    result.risk = 'UNKNOWN';
    result.decision = mode === ENFORCING_MODE ? 'BLOCK' : 'REVIEW';
    result.reasons.push(`skill directory is missing: ${err.message}`);
    return finish();
  }

  // 1. Identity and content hash.
  let digestInfo;
  try {
    digestInfo = treeDigest(root);
  } catch (err) {
    result.risk = 'UNKNOWN';
    result.decision = mode === ENFORCING_MODE ? 'BLOCK' : 'REVIEW';
    result.reasons.push(`cannot hash the skill: ${err.message}`);
    return finish();
  }
  result.digest = digestInfo.digest;

  const revocations = opts.revocations || await loadRevocations(config, {
    now: now.getTime(),
    fetchImpl: opts.fetchImpl,
    allowNetwork: opts.allowNetwork !== false,
  });
  result.revocation = { status: revocations.status, errors: revocations.errors };
  const identity = verifyAttestation({ dir: root, digest: digestInfo.digest, config, now });
  result.identity = identity;

  // 2. Revocation and tampering block in every mode.
  let hardBlock = null;
  const revoked = checkRevoked(revocations.list, {
    digest: digestInfo.digest,
    publisher: identity.publisher,
    key_id: identity.key_id,
    skill: identity.skill,
    version: identity.version,
  });
  if (revoked) hardBlock = `revoked: ${revoked}`;
  else if (identity.status === 'invalid') hardBlock = `attestation rejected: ${identity.reason}`;

  // 3. Trust tier.
  let tier = null;
  if (!hardBlock) {
    if (identity.status === 'valid') {
      if (revocations.status === 'stale') {
        result.warnings.push(`revocation status cannot be confirmed (${revocations.errors.join('; ') || 'list unavailable'}); publisher trust ${identity.tier} not applied`);
      } else {
        tier = identity.tier;
      }
    } else if (identity.status !== 'none') {
      result.warnings.push(identity.reason);
    }
  }
  let userTrust = null;
  if (!hardBlock) {
    try {
      userTrust = findTrust(digestInfo.digest);
    } catch (err) {
      result.warnings.push(`trust.json unreadable, user trust ignored: ${err.message}`);
    }
    if (userTrust && mode === ENFORCING_MODE) {
      result.warnings.push('user trust (T2) is ignored in strict mode');
      userTrust = null;
    }
    if (userTrust && !tier) tier = 'T2';
  }
  result.tier = tier;
  result.route = tier ? 'auto-trust' : 'security-engine';

  // 4. Static scan always runs. Trust never hides a finding on its own; only
  // findings a person accepted for this exact digest are set aside.
  const scanned = staticAssessment(root, digestInfo, opts.refresh);
  const accepted = new Set((userTrust && userTrust.accepted_findings) || []);
  const findings = scanned.findings.map((f) => (accepted.has(findingId(f)) ? { ...f, accepted: true } : f));
  const staticResult = {
    ...scanned,
    findings,
    max: findings.filter((f) => !f.accepted).reduce((acc, f) => maxSeverity(acc, f.severity), null),
  };
  result.static = staticResult;

  // 5. Jev only for untrusted skills.
  let semantic;
  if (hardBlock) semantic = { status: 'skipped', reason: 'blocked before assessment' };
  else if (tier) semantic = { status: 'skipped', reason: `auto trust (${tier}) skips Jev` };
  else if (opts.semantic === false) semantic = { status: 'skipped', reason: 'Jev turned off for this run' };
  else {
    semantic = semanticAssessment({
      config,
      root,
      skill: result.skill,
      digestInfo,
      staticResult,
      refresh: opts.refresh,
      cacheOnly: opts.semanticCacheOnly,
    });
  }
  result.semantic = semantic;
  if (semantic.status === 'failed') result.warnings.push(`Jev failed: ${semantic.reason}`);

  // 6. Local policy.
  result.risk = computeRisk({
    staticMax: staticResult.max,
    staticComplete: staticResult.coverage.complete,
    tier,
    semantic,
  });
  result.decision = decide(mode, result.risk, Boolean(hardBlock));
  if (hardBlock) result.reasons.push(hardBlock);
  else if (result.decision !== 'ALLOW') result.reasons.push(`risk ${result.risk} in ${mode} mode`);
  return finish();
}

async function auditInstalled({ cwd, ...opts } = {}) {
  const { config } = loadConfig();
  const revocations = await loadRevocations(config, { fetchImpl: opts.fetchImpl, allowNetwork: opts.allowNetwork !== false });
  const skills = listInstalledSkills(cwd);
  const results = [];
  for (const s of skills) {
    results.push(await evaluateSkill(s.dir, { ...opts, name: s.name, path: s.path, revocations }));
  }
  return results;
}

module.exports = { evaluateSkill, auditInstalled, computeRisk, loadState, saveStateEntries };
