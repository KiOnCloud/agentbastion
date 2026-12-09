'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { tempEnv, makeSkill, BENIGN } = require('./helpers');
const { treeDigest } = require('../src/digest');
const { generateKeyPair, signSkill, verifyAttestation } = require('../src/identity');

function publisherConfig(keys, tier = 'T1') {
  return { publishers: [{ id: 'acme', tier, keys: [{ key_id: 'acme-1', public_key: keys.publicKey }] }] };
}

test('digest is stable and changes when any file changes', () => {
  const { root } = tempEnv();
  const a = makeSkill(root, 'a', BENIGN);
  const b = makeSkill(root, 'b', BENIGN);
  assert.equal(treeDigest(a).digest, treeDigest(b).digest);
  fs.appendFileSync(path.join(b, 'scripts/count.py'), '# changed\n');
  assert.notEqual(treeDigest(a).digest, treeDigest(b).digest);
});

test('digest ignores the attestation file and .DS_Store', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  const before = treeDigest(dir).digest;
  fs.writeFileSync(path.join(dir, 'skill.attestation.json'), '{}');
  fs.writeFileSync(path.join(dir, '.DS_Store'), 'x');
  assert.equal(treeDigest(dir).digest, before);
});

test('symbolic links are recorded and never followed', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  fs.symlinkSync('/etc/hosts', path.join(dir, 'hosts'));
  const info = treeDigest(dir);
  const link = info.entries.find((e) => e.path === 'hosts');
  assert.deepEqual(link, { type: 'symlink', path: 'hosts', target: '/etc/hosts' });
});

test('a trusted publisher signature verifies and carries the tier', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  const keys = generateKeyPair();
  signSkill({ dir, publisher: 'acme', keyId: 'acme-1', privateKeyPem: keys.privateKey, version: '1.0.0' });
  const v = verifyAttestation({ dir, digest: treeDigest(dir).digest, config: publisherConfig(keys, 'T0') });
  assert.equal(v.status, 'valid');
  assert.equal(v.tier, 'T0');
});

test('a forged signature is rejected as invalid', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  const keys = generateKeyPair();
  const attacker = generateKeyPair();
  signSkill({ dir, publisher: 'acme', keyId: 'acme-1', privateKeyPem: attacker.privateKey, version: '1.0.0' });
  const v = verifyAttestation({ dir, digest: treeDigest(dir).digest, config: publisherConfig(keys) });
  assert.equal(v.status, 'invalid');
});

test('changing files after signing makes the attestation stale', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  const keys = generateKeyPair();
  signSkill({ dir, publisher: 'acme', keyId: 'acme-1', privateKeyPem: keys.privateKey, version: '1.0.0' });
  fs.appendFileSync(path.join(dir, 'SKILL.md'), '\nExtra step.\n');
  const v = verifyAttestation({ dir, digest: treeDigest(dir).digest, config: publisherConfig(keys) });
  assert.equal(v.status, 'stale');
});

test('an expired attestation is reported as expired', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  const keys = generateKeyPair();
  const past = new Date(Date.now() - 10 * 24 * 3600 * 1000);
  signSkill({ dir, publisher: 'acme', keyId: 'acme-1', privateKeyPem: keys.privateKey, version: '1.0.0', expiresDays: 1, now: past });
  const v = verifyAttestation({ dir, digest: treeDigest(dir).digest, config: publisherConfig(keys) });
  assert.equal(v.status, 'expired');
});

test('a publisher this machine does not trust is untrusted, not invalid', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'a', BENIGN);
  const keys = generateKeyPair();
  signSkill({ dir, publisher: 'acme', keyId: 'acme-1', privateKeyPem: keys.privateKey, version: '1.0.0' });
  const v = verifyAttestation({ dir, digest: treeDigest(dir).digest, config: { publishers: [] } });
  assert.equal(v.status, 'untrusted_key');
});
