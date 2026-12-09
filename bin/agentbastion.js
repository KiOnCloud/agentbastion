#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { home, homeFile } = require('../src/home');
const { loadConfig, addPublisher, removePublisher } = require('../src/config');
const { treeDigest } = require('../src/digest');
const { generateKeyPair, signSkill } = require('../src/identity');
const { loadRevocations, addLocalRevocation } = require('../src/revocation');
const { loadTrust, addTrust, revokeTrust, findingId } = require('../src/trust');
const { loadMode, setMode, isLowering, MODES, ConfirmationRequired } = require('../src/policy');
const { evaluateSkill, auditInstalled, saveStateEntries, loadState } = require('../src/engine');
const { SCANNER_REVISION } = require('../src/static-scan');
const { summarize, auditTable, scanReport } = require('../src/report');
const { scanTarget } = require('../src/repo-scan');
const { UnsupportedTarget } = require('../src/repo-fetch');

const EXIT = { ok: 0, failure: 1, usage: 2, confirm: 3, missing: 5, flagged: 6 };
const BOOLEAN_FLAGS = new Set(['all', 'json', 'no-semantic', 'refresh', 'verbose', 'offline', 'help', 'accept-findings', 'markdown', 'no-follow']);

class UsageError extends Error {}
class MissingTarget extends Error {}

const HELP = `agentbastion: the agent guard for Claude Code. Scan plugins before you install them, check skills when they load

Usage:
  agentbastion scan <git-url|owner/repo|dir> [--ref <branch|tag|sha>] [--mode advisory|guarded|strict]
                  [--json|--markdown] [--out <file>] [--verbose] [--no-follow] [--no-semantic] [--offline]
  agentbastion audit [<skill-dir>...] [--all] [--mode advisory|guarded|strict] [--no-semantic] [--refresh] [--json] [--verbose]
  agentbastion status [--json] [--refresh]
  agentbastion policy [advisory|guarded|strict]
  agentbastion trust add <skill-dir> [--reason <text>] [--accept-findings]   (your own terminal only)
  agentbastion trust list [--json]
  agentbastion trust revoke <digest>
  agentbastion publisher add <id> --tier T0|T1 --key-id <id> --public-key <pem-file>   (your own terminal only)
  agentbastion publisher list [--json]
  agentbastion publisher remove <id>
  agentbastion revoke publisher|key|digest <value>
  agentbastion digest <skill-dir> [--json]
  agentbastion keygen --out <dir>
  agentbastion sign <skill-dir> --publisher <id> --key-id <id> --private-key <pem-file> --version <v> [--skill <name>] [--expires-days <n>]

Exit status: 0 ok, 1 failure, 2 usage, 3 needs confirmation at an interactive terminal,
5 target missing, 6 a skill needs review or is blocked.
Settings live in ${home()} (override with AGENTBASTION_HOME).`;

function parseArgs(argv) {
  const out = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      out._.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    if (eq !== -1) {
      out.flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      continue;
    }
    const key = arg.slice(2);
    if (BOOLEAN_FLAGS.has(key)) {
      out.flags[key] = true;
      continue;
    }
    const value = argv[i + 1];
    if (value === undefined || value.startsWith('--')) throw new UsageError(`--${key} needs a value`);
    out.flags[key] = value;
    i += 1;
  }
  return out;
}

// Trust-raising and protection-lowering changes need a person at a real
// terminal. Agents, pipes and --yes cannot answer this prompt.
async function confirmInteractive(question) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await new Promise((resolve) => rl.question(`${question}\nType "yes" to confirm: `, resolve));
  rl.close();
  return answer.trim() === 'yes';
}

function print(flags, data, text) {
  process.stdout.write(flags.json ? `${JSON.stringify(data, null, 2)}\n` : `${text}\n`);
}

function requireDir(dir) {
  if (!dir) throw new UsageError('a skill directory is required');
  const abs = path.resolve(dir);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) throw new MissingTarget(`not a directory: ${abs}`);
  return abs;
}

async function cmdAudit({ _: targets, flags }) {
  if (flags.mode && !MODES.includes(flags.mode)) throw new UsageError(`--mode must be one of ${MODES.join(', ')}`);
  const opts = {
    mode: flags.mode,
    semantic: flags['no-semantic'] ? false : undefined,
    refresh: Boolean(flags.refresh),
    allowNetwork: !flags.offline,
    source: 'cli',
  };
  let results;
  if (flags.all) {
    results = await auditInstalled({ cwd: process.cwd(), ...opts });
    if (!flags.mode) saveStateEntries(results, { replace: true });
  } else {
    if (!targets.length) throw new UsageError('give skill directories or --all');
    results = [];
    for (const t of targets) results.push(await evaluateSkill(requireDir(t), opts));
    if (!flags.mode) saveStateEntries(results);
  }
  print(flags, results, auditTable(results, { verbose: Boolean(flags.verbose) }));
  return results.some((r) => r.decision !== 'ALLOW') ? EXIT.flagged : EXIT.ok;
}

// Clones (or reads) a repository that is not installed yet, evaluates every
// plugin, skill, hook and MCP server in it and prints one report. Nothing
// from the repository runs, and a clone is removed afterwards.
async function cmdScan({ _: [target], flags }) {
  if (!target) throw new UsageError('give a git URL, owner/repo or a directory');
  if (flags.mode && !MODES.includes(flags.mode)) throw new UsageError(`--mode must be one of ${MODES.join(', ')}`);
  if (flags.json && flags.markdown) throw new UsageError('use either --json or --markdown');
  let result;
  try {
    result = await scanTarget(target, {
      ref: flags.ref,
      mode: flags.mode,
      semantic: flags['no-semantic'] ? false : undefined,
      allowNetwork: !flags.offline,
      follow: !flags['no-follow'],
    });
  } catch (err) {
    if (err instanceof UnsupportedTarget) throw new MissingTarget(err.message);
    throw err;
  }
  const out = flags.json
    ? `${JSON.stringify(result, null, 2)}\n`
    : `${scanReport(result, { markdown: Boolean(flags.markdown), verbose: Boolean(flags.verbose) })}\n`;
  if (flags.out) {
    const file = path.resolve(flags.out);
    fs.writeFileSync(file, out);
    process.stdout.write(`agentbastion scan: ${result.decision}, report written to ${file}\n`);
  } else {
    process.stdout.write(out);
  }
  return result.decision === 'ALLOW' ? EXIT.ok : EXIT.flagged;
}

function eventsSince(ms) {
  const counts = { ALLOW: 0, REVIEW: 0, BLOCK: 0 };
  let text = '';
  try {
    text = fs.readFileSync(homeFile('events.jsonl'), 'utf8');
  } catch {
    return counts;
  }
  const since = Date.now() - ms;
  for (const line of text.split('\n')) {
    if (!line) continue;
    try {
      const e = JSON.parse(line);
      if (Date.parse(e.at) >= since && counts[e.decision] !== undefined) counts[e.decision] += 1;
    } catch {
      // Skip a torn line.
    }
  }
  return counts;
}

async function cmdStatus({ flags }) {
  const mode = loadMode();
  const { config, error } = loadConfig();
  const revocations = await loadRevocations(config, { allowNetwork: Boolean(flags.refresh) });
  let trustCount = 0;
  let trustError = null;
  try {
    trustCount = loadTrust().entries.length;
  } catch (err) {
    trustError = err.message;
  }
  const state = loadState();
  const decisions = Object.values(state.skills).reduce((acc, s) => ({ ...acc, [s.decision]: (acc[s.decision] || 0) + 1 }), {});
  const data = {
    home: home(),
    mode: mode.mode,
    mode_source: mode.source,
    errors: [mode.error, error, trustError].filter(Boolean),
    scanner: SCANNER_REVISION,
    jev: config.semantic.enabled ? { enabled: true, provider: config.semantic.command } : { enabled: false },
    publishers: config.publishers.map((p) => ({ id: p.id, tier: p.tier, keys: (p.keys || []).map((k) => k.key_id) })),
    user_trust_entries: trustCount,
    revocation: { file: config.revocation.file || homeFile('revocations.json'), url: config.revocation.url, status: revocations.status, errors: revocations.errors },
    last_audit: { at: state.updated_at || null, decisions },
    events_24h: eventsSince(24 * 3600 * 1000),
  };
  const text = [
    `mode: ${data.mode} (${data.mode_source})`,
    ...data.errors.map((e) => `error: ${e}`),
    `scanner: ${data.scanner}`,
    `jev: ${data.jev.enabled ? `on (${data.jev.provider.join(' ')})` : 'off'}`,
    `publishers: ${data.publishers.length ? data.publishers.map((p) => `${p.id} ${p.tier}`).join(', ') : 'none'}`,
    `user trust (T2): ${data.user_trust_entries} digest(s)`,
    `revocation: ${data.revocation.status}${data.revocation.url ? ` (${data.revocation.url})` : ''}${data.revocation.errors.length ? ` - ${data.revocation.errors.join('; ')}` : ''}`,
    `last audit: ${data.last_audit.at || 'never'} ${JSON.stringify(decisions)}`,
    `last 24h: ${data.events_24h.ALLOW} allowed, ${data.events_24h.REVIEW} review, ${data.events_24h.BLOCK} blocked`,
  ].join('\n');
  print(flags, data, text);
  return EXIT.ok;
}

async function cmdPolicy({ _: [mode], flags }) {
  const current = loadMode();
  if (!mode) {
    print(flags, current, `${current.mode} (${current.source})${current.error ? `\nerror: ${current.error}` : ''}`);
    return EXIT.ok;
  }
  if (!MODES.includes(mode)) throw new UsageError(`mode must be one of ${MODES.join(', ')}`);
  let confirmed = false;
  if (isLowering(current.mode, mode)) {
    confirmed = await confirmInteractive(`Lower skill protection from ${current.mode} to ${mode}?`);
    if (!confirmed) throw new ConfirmationRequired(`lowering from ${current.mode} to ${mode} needs you to confirm at an interactive terminal`);
  }
  const change = setMode(mode, { interactiveConfirmed: confirmed });
  print(flags, change, `mode: ${change.from} -> ${change.to}`);
  return EXIT.ok;
}

async function cmdTrust({ _: [sub, arg], flags }) {
  if (sub === 'list') {
    const { entries } = loadTrust();
    print(flags, entries, entries.length ? entries.map((e) => `${e.digest}  ${e.skill}  ${e.added_at}  ${e.reason}`).join('\n') : 'no trusted digests');
    return EXIT.ok;
  }
  if (sub === 'revoke') {
    if (!arg) throw new UsageError('give the digest to revoke');
    const removed = revokeTrust(arg);
    print(flags, { removed }, removed ? `trust removed for ${arg}` : `no trust entry for ${arg}`);
    return removed ? EXIT.ok : EXIT.missing;
  }
  if (sub === 'add') {
    const dir = requireDir(arg);
    const result = await evaluateSkill(dir, { record: false, semantic: false });
    process.stdout.write(`${summarize(result, { maxFindings: 50 })}\n`);
    if (!result.digest) throw new Error('cannot compute the digest of this skill');
    if (result.reasons.some((r) => /^(revoked|attestation rejected)/.test(r))) {
      throw new Error('a revoked or tampered skill cannot be trusted');
    }
    const acceptedFindings = flags['accept-findings'] ? result.static.findings.map(findingId) : [];
    const question = acceptedFindings.length
      ? `Trust exactly this content (${result.digest}) of "${result.skill}" and accept all ${acceptedFindings.length} finding(s) listed above? Any change to its files drops this.`
      : `Trust exactly this content (${result.digest}) of "${result.skill}"? It does not lower the findings above and stops applying when any file changes.`;
    const ok = await confirmInteractive(question);
    if (!ok) throw new ConfirmationRequired('adding trust needs you to confirm at an interactive terminal');
    const entry = addTrust({ digest: result.digest, skill: result.skill, dir: result.dir, reason: flags.reason, acceptedFindings });
    print(flags, entry, `trusted ${entry.digest} (${entry.skill}) as T2${acceptedFindings.length ? `, ${acceptedFindings.length} finding(s) accepted` : ''}`);
    return EXIT.ok;
  }
  throw new UsageError('trust needs add, list or revoke');
}

async function cmdPublisher({ _: [sub, id], flags }) {
  if (sub === 'list') {
    const { config } = loadConfig();
    print(flags, config.publishers, config.publishers.length
      ? config.publishers.map((p) => `${p.id}  ${p.tier}  keys: ${(p.keys || []).map((k) => k.key_id).join(', ')}`).join('\n')
      : 'no trusted publishers');
    return EXIT.ok;
  }
  if (sub === 'remove') {
    if (!id) throw new UsageError('give the publisher id');
    const removed = removePublisher(id);
    print(flags, { removed }, removed ? `publisher ${id} removed` : `no publisher ${id}`);
    return removed ? EXIT.ok : EXIT.missing;
  }
  if (sub === 'add') {
    if (!id || !flags.tier || !flags['key-id'] || !flags['public-key']) {
      throw new UsageError('publisher add needs <id> --tier --key-id --public-key');
    }
    const pem = fs.readFileSync(path.resolve(flags['public-key']), 'utf8');
    const ok = await confirmInteractive(`Trust every skill that ${id} signs with key ${flags['key-id']} as ${flags.tier}?`);
    if (!ok) throw new ConfirmationRequired('adding a trusted publisher needs you to confirm at an interactive terminal');
    const pub = addPublisher({ id, tier: flags.tier, keyId: flags['key-id'], publicKeyPem: pem });
    print(flags, pub, `publisher ${pub.id} trusted as ${pub.tier}`);
    return EXIT.ok;
  }
  throw new UsageError('publisher needs add, list or remove');
}

async function cmdRevoke({ _: [kind, value], flags }) {
  const { config, error } = loadConfig();
  if (error) throw new Error(error);
  addLocalRevocation(config, kind, value);
  print(flags, { kind, value }, `revoked ${kind} ${value}`);
  return EXIT.ok;
}

async function cmdKeygen({ flags }) {
  if (!flags.out) throw new UsageError('keygen needs --out <dir>');
  const dir = path.resolve(flags.out);
  fs.mkdirSync(dir, { recursive: true });
  const priv = path.join(dir, 'private.pem');
  const pub = path.join(dir, 'public.pem');
  if (fs.existsSync(priv)) throw new Error(`${priv} already exists`);
  const keys = generateKeyPair();
  fs.writeFileSync(priv, keys.privateKey, { mode: 0o600 });
  fs.writeFileSync(pub, keys.publicKey);
  print(flags, { private_key: priv, public_key: pub }, `wrote ${priv} (keep it secret) and ${pub}`);
  return EXIT.ok;
}

async function cmdSign({ _: [dir], flags }) {
  const target = requireDir(dir);
  for (const f of ['publisher', 'key-id', 'private-key', 'version']) {
    if (!flags[f]) throw new UsageError(`sign needs --${f}`);
  }
  const days = flags['expires-days'] ? Number(flags['expires-days']) : 90;
  if (!Number.isFinite(days) || days <= 0) throw new UsageError('--expires-days must be a positive number');
  const att = signSkill({
    dir: target,
    publisher: flags.publisher,
    keyId: flags['key-id'],
    privateKeyPem: fs.readFileSync(path.resolve(flags['private-key']), 'utf8'),
    version: flags.version,
    skill: flags.skill,
    expiresDays: days,
  });
  print(flags, att, `signed ${att.payload.skill}@${att.payload.version} ${att.payload.digest}, expires ${att.payload.expires_at}`);
  return EXIT.ok;
}

async function cmdDigest({ _: [dir], flags }) {
  const info = treeDigest(requireDir(dir));
  print(flags, info, info.digest);
  return EXIT.ok;
}

const COMMANDS = {
  scan: cmdScan,
  audit: cmdAudit,
  status: cmdStatus,
  policy: cmdPolicy,
  trust: cmdTrust,
  publisher: cmdPublisher,
  revoke: cmdRevoke,
  keygen: cmdKeygen,
  sign: cmdSign,
  digest: cmdDigest,
};

async function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`agentbastion: ${err.message}\n`);
    return EXIT.usage;
  }
  const [name, ...rest] = args._;
  if (!name || args.flags.help || name === 'help') {
    process.stdout.write(`${HELP}\n`);
    return name || args.flags.help ? EXIT.ok : EXIT.usage;
  }
  const command = COMMANDS[name];
  if (!command) {
    process.stderr.write(`agentbastion: unknown command ${name}\n\n${HELP}\n`);
    return EXIT.usage;
  }
  try {
    return await command({ _: rest, flags: args.flags });
  } catch (err) {
    process.stderr.write(`agentbastion: ${err.message}\n`);
    if (err instanceof UsageError) return EXIT.usage;
    if (err instanceof ConfirmationRequired) return EXIT.confirm;
    if (err instanceof MissingTarget) return EXIT.missing;
    return EXIT.failure;
  }
}

main(process.argv.slice(2)).then((code) => process.exit(code));
