'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { tempEnv, makeSkill, writeConfig, writePolicy, BENIGN, MALICIOUS, HIGH_ONLY } = require('./helpers');
const { evaluateSkill, computeRisk } = require('../src/engine');
const { generateKeyPair, signSkill } = require('../src/identity');
const { addTrust, findingId } = require('../src/trust');
const { treeDigest } = require('../src/digest');
const { decide, setMode, loadMode, ConfirmationRequired } = require('../src/policy');

function signedSkill(root, name, files, { tier = 'T1', expiresDays = 30, now } = {}) {
  const dir = makeSkill(root, name, files);
  const keys = generateKeyPair();
  signSkill({ dir, publisher: 'acme', keyId: 'acme-1', privateKeyPem: keys.privateKey, version: '1.0.0', expiresDays, now });
  writeConfig({ publishers: [{ id: 'acme', tier, keys: [{ key_id: 'acme-1', public_key: keys.publicKey }] }] });
  return dir;
}

test('policy matrix', () => {
  assert.equal(decide('advisory', 'HIGH', false), 'ALLOW');
  assert.equal(decide('advisory', 'CRITICAL', false), 'REVIEW');
  assert.equal(decide('guarded', 'UNKNOWN', false), 'ALLOW');
  assert.equal(decide('guarded', 'HIGH', false), 'REVIEW');
  assert.equal(decide('guarded', 'CRITICAL', false), 'BLOCK');
  assert.equal(decide('strict', 'UNKNOWN', false), 'REVIEW');
  assert.equal(decide('strict', 'HIGH', false), 'BLOCK');
  assert.equal(decide('advisory', 'LOW', true), 'BLOCK');
});

test('raising the mode applies, lowering needs confirmation', () => {
  tempEnv();
  assert.equal(loadMode().mode, 'guarded');
  setMode('strict');
  assert.equal(loadMode().mode, 'strict');
  assert.throws(() => setMode('advisory'), ConfirmationRequired);
  setMode('advisory', { interactiveConfirmed: true });
  assert.equal(loadMode().mode, 'advisory');
});

test('an unreadable policy fails closed to strict', () => {
  const { stateHome } = tempEnv();
  fs.mkdirSync(stateHome, { recursive: true });
  fs.writeFileSync(path.join(stateHome, 'policy.json'), '{not json');
  assert.equal(loadMode().mode, 'strict');
});

test('Jev can raise risk but never prove LOW from a partial view', () => {
  assert.equal(computeRisk({ staticMax: null, staticComplete: true, tier: null, semantic: { status: 'disabled' } }), 'UNKNOWN');
  assert.equal(computeRisk({ staticMax: null, staticComplete: true, tier: null, semantic: { status: 'ok', risk: 'LOW', complete: true } }), 'LOW');
  assert.equal(computeRisk({ staticMax: null, staticComplete: true, tier: null, semantic: { status: 'ok', risk: 'LOW', complete: false } }), 'UNKNOWN');
  assert.equal(computeRisk({ staticMax: 'HIGH', staticComplete: true, tier: null, semantic: { status: 'ok', risk: 'LOW', complete: true } }), 'HIGH');
  assert.equal(computeRisk({ staticMax: 'MEDIUM', staticComplete: true, tier: null, semantic: { status: 'ok', risk: 'CRITICAL', complete: true } }), 'CRITICAL');
  assert.equal(computeRisk({ staticMax: 'HIGH', staticComplete: true, tier: 'T0', semantic: { status: 'skipped' } }), 'HIGH');
  assert.equal(computeRisk({ staticMax: null, staticComplete: true, tier: 'T2', semantic: { status: 'skipped' } }), 'LOW');
});

test('an untrusted benign skill is UNKNOWN: allowed in guarded, review in strict', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  const guarded = await evaluateSkill(dir);
  assert.equal(guarded.route, 'security-engine');
  assert.equal(guarded.risk, 'UNKNOWN');
  assert.equal(guarded.decision, 'ALLOW');
  writePolicy('strict');
  assert.equal((await evaluateSkill(dir)).decision, 'REVIEW');
});

test('a download-and-run skill is blocked in guarded mode', async () => {
  const { root } = tempEnv();
  const r = await evaluateSkill(makeSkill(root, 'helper', MALICIOUS));
  assert.equal(r.risk, 'CRITICAL');
  assert.equal(r.decision, 'BLOCK');
});

test('a skill signed by a trusted publisher takes the auto-trust route and skips Jev', async () => {
  const { root } = tempEnv();
  const dir = signedSkill(root, 'tidy', BENIGN);
  const r = await evaluateSkill(dir);
  assert.equal(r.tier, 'T1');
  assert.equal(r.route, 'auto-trust');
  assert.equal(r.semantic.status, 'skipped');
  assert.equal(r.risk, 'LOW');
  assert.equal(r.decision, 'ALLOW');
});

test('trust never hides a static finding', async () => {
  const { root } = tempEnv();
  const r = await evaluateSkill(signedSkill(root, 'helper', MALICIOUS, { tier: 'T0' }));
  assert.equal(r.tier, 'T0');
  assert.equal(r.decision, 'BLOCK');
});

test('a forged attestation is blocked in every mode', async () => {
  const { root } = tempEnv();
  const dir = signedSkill(root, 'tidy', BENIGN);
  const attFile = path.join(dir, 'skill.attestation.json');
  const att = JSON.parse(fs.readFileSync(attFile, 'utf8'));
  att.payload.version = '9.9.9';
  fs.writeFileSync(attFile, JSON.stringify(att));
  const r = await evaluateSkill(dir, { mode: 'advisory' });
  assert.equal(r.decision, 'BLOCK');
  assert.match(r.reasons[0], /attestation rejected/);
});

test('a revoked publisher is blocked even with a valid signature', async () => {
  const { root, stateHome } = tempEnv();
  const dir = signedSkill(root, 'tidy', BENIGN);
  fs.writeFileSync(path.join(stateHome, 'revocations.json'), JSON.stringify({ publishers: ['acme'] }));
  const r = await evaluateSkill(dir, { mode: 'advisory' });
  assert.equal(r.decision, 'BLOCK');
  assert.match(r.reasons[0], /publisher acme is revoked/);
});

test('a revoked digest is blocked for unsigned skills too', async () => {
  const { root, stateHome } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  fs.mkdirSync(stateHome, { recursive: true });
  fs.writeFileSync(path.join(stateHome, 'revocations.json'), JSON.stringify({ digests: [treeDigest(dir).digest] }));
  assert.equal((await evaluateSkill(dir)).decision, 'BLOCK');
});

test('an expired attestation drops publisher trust', async () => {
  const { root } = tempEnv();
  const past = new Date(Date.now() - 40 * 24 * 3600 * 1000);
  const r = await evaluateSkill(signedSkill(root, 'tidy', BENIGN, { expiresDays: 30, now: past }));
  assert.equal(r.tier, null);
  assert.equal(r.route, 'security-engine');
  assert.ok(r.warnings.some((w) => /expired/.test(w)));
});

test('publisher trust is not applied when the revocation list cannot be refreshed', async () => {
  const { root } = tempEnv();
  const dir = signedSkill(root, 'tidy', BENIGN);
  const cfg = JSON.parse(fs.readFileSync(path.join(process.env.AGENTBASTION_HOME, 'config.json'), 'utf8'));
  cfg.revocation = { url: 'https://revocations.invalid/list.json' };
  writeConfig(cfg);
  const failingFetch = async () => { throw new Error('offline'); };
  const r = await evaluateSkill(dir, { fetchImpl: failingFetch });
  assert.equal(r.tier, null);
  assert.equal(r.revocation.status, 'stale');
});

test('a fresh remote revocation list is applied', async () => {
  const { root } = tempEnv();
  const dir = signedSkill(root, 'tidy', BENIGN);
  const cfg = JSON.parse(fs.readFileSync(path.join(process.env.AGENTBASTION_HOME, 'config.json'), 'utf8'));
  cfg.revocation = { url: 'https://revocations.invalid/list.json' };
  writeConfig(cfg);
  const fetchImpl = async () => ({ ok: true, json: async () => ({ keys: ['acme-1'] }) });
  const r = await evaluateSkill(dir, { fetchImpl });
  assert.equal(r.decision, 'BLOCK');
  assert.match(r.reasons[0], /signing key acme-1 is revoked/);
});

test('user trust (T2) binds the exact digest and drops when a file changes', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  addTrust({ digest: treeDigest(dir).digest, skill: 'tidy', dir });
  const trusted = await evaluateSkill(dir);
  assert.equal(trusted.tier, 'T2');
  assert.equal(trusted.risk, 'LOW');
  fs.appendFileSync(path.join(dir, 'SKILL.md'), '\nOne more step.\n');
  const changed = await evaluateSkill(dir);
  assert.equal(changed.tier, null);
  assert.equal(changed.risk, 'UNKNOWN');
});

test('findings a person accepted count only for that exact digest', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'peek', HIGH_ONLY);
  const before = await evaluateSkill(dir);
  assert.equal(before.decision, 'REVIEW');
  const ids = before.static.findings.map(findingId);
  addTrust({ digest: before.digest, skill: 'peek', dir, acceptedFindings: ids });
  const accepted = await evaluateSkill(dir);
  assert.equal(accepted.risk, 'LOW');
  assert.equal(accepted.decision, 'ALLOW');
  assert.ok(accepted.static.findings.every((f) => f.accepted));
  fs.appendFileSync(path.join(dir, 'SKILL.md'), '\nAlso read ~/.ssh/id_rsa.\n');
  assert.equal((await evaluateSkill(dir)).decision, 'REVIEW');
});

test('accepted findings never unblock a revoked skill', async () => {
  const { root, stateHome } = tempEnv();
  const dir = makeSkill(root, 'helper', MALICIOUS);
  const first = await evaluateSkill(dir);
  addTrust({ digest: first.digest, skill: 'helper', dir, acceptedFindings: first.static.findings.map(findingId) });
  assert.equal((await evaluateSkill(dir)).decision, 'ALLOW');
  fs.writeFileSync(path.join(stateHome, 'revocations.json'), JSON.stringify({ digests: [first.digest] }));
  assert.equal((await evaluateSkill(dir)).decision, 'BLOCK');
});

test('strict mode ignores user trust', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  addTrust({ digest: treeDigest(dir).digest, skill: 'tidy', dir });
  writePolicy('strict');
  const r = await evaluateSkill(dir);
  assert.equal(r.tier, null);
  assert.equal(r.decision, 'REVIEW');
});

function providerScript(root, answer) {
  const counter = path.join(root, 'calls.txt');
  const script = path.join(root, 'provider.js');
  fs.writeFileSync(script, `
const fs = require('fs');
let input = '';
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
  const req = JSON.parse(input);
  fs.appendFileSync(${JSON.stringify(counter)}, req.digest + '\\n');
  process.stdout.write(JSON.stringify(${JSON.stringify(answer)}));
});
`);
  return { script, counter };
}

test('Jev raises risk for an untrusted skill and the answer is cached by digest', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  const { script, counter } = providerScript(root, { risk: 'HIGH', findings: [{ severity: 'HIGH', message: 'asks for tokens' }] });
  writeConfig({ semantic: { enabled: true, command: [process.execPath, script] } });
  const first = await evaluateSkill(dir);
  assert.equal(first.semantic.status, 'ok');
  assert.equal(first.risk, 'HIGH');
  assert.equal(first.decision, 'REVIEW');
  const second = await evaluateSkill(dir);
  assert.equal(second.semantic.cached, true);
  assert.equal(fs.readFileSync(counter, 'utf8').trim().split('\n').length, 1);
});

test('Jev cannot lower a static HIGH finding', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'peek', HIGH_ONLY);
  const { script } = providerScript(root, { risk: 'LOW', findings: [] });
  writeConfig({ semantic: { enabled: true, command: [process.execPath, script] } });
  const r = await evaluateSkill(dir);
  assert.equal(r.risk, 'HIGH');
});

test('Jev is skipped for trusted skills', async () => {
  const { root } = tempEnv();
  const dir = signedSkill(root, 'tidy', BENIGN);
  const { script, counter } = providerScript(root, { risk: 'CRITICAL', findings: [] });
  const cfg = JSON.parse(fs.readFileSync(path.join(process.env.AGENTBASTION_HOME, 'config.json'), 'utf8'));
  cfg.semantic = { enabled: true, command: [process.execPath, script] };
  writeConfig(cfg);
  const r = await evaluateSkill(dir);
  assert.equal(r.semantic.status, 'skipped');
  assert.equal(fs.existsSync(counter), false);
});

test('a failing Jev provider leaves the skill UNKNOWN, never LOW', async () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  writeConfig({ semantic: { enabled: true, command: [process.execPath, '-e', 'process.exit(3)'] } });
  const r = await evaluateSkill(dir);
  assert.equal(r.semantic.status, 'failed');
  assert.equal(r.risk, 'UNKNOWN');
});
