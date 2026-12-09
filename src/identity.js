'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { canonicalJson } = require('./util');
const { treeDigest, ATTESTATION_FILE } = require('./digest');
const { TIERS } = require('./config');

const REQUIRED_FIELDS = ['publisher', 'skill', 'version', 'digest', 'key_id', 'issued_at', 'expires_at'];
const CLOCK_SKEW_MS = 5 * 60 * 1000;

// Attestation statuses:
//   none           no attestation file
//   invalid        malformed, or a trusted key's signature does not verify (tampering)
//   untrusted_key  signed by a publisher or key this machine does not trust
//   stale          valid signature, but the files changed since signing
//   expired        valid signature and digest, past expires_at
//   valid          trusted publisher, signature, digest and validity window all hold
function verifyAttestation({ dir, digest, config, now = new Date() }) {
  const file = path.join(dir, ATTESTATION_FILE);
  let att;
  try {
    if (!fs.existsSync(file)) return { status: 'none' };
    att = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    return { status: 'invalid', reason: `attestation unreadable: ${err.message}` };
  }

  const payload = att && att.payload;
  if (!att || att.schema !== 1 || typeof att.signature !== 'string' || !payload || typeof payload !== 'object') {
    return { status: 'invalid', reason: 'attestation is malformed' };
  }
  for (const field of REQUIRED_FIELDS) {
    if (typeof payload[field] !== 'string' || !payload[field]) {
      return { status: 'invalid', reason: `attestation is missing ${field}` };
    }
  }

  const claim = {
    publisher: payload.publisher,
    skill: payload.skill,
    version: payload.version,
    key_id: payload.key_id,
    expires_at: payload.expires_at,
  };

  const publisher = config.publishers.find((p) => p.id === payload.publisher);
  const key = publisher && TIERS.includes(publisher.tier)
    ? (publisher.keys || []).find((k) => k.key_id === payload.key_id)
    : null;
  if (!key) {
    return { ...claim, status: 'untrusted_key', reason: `publisher ${payload.publisher} key ${payload.key_id} is not trusted on this machine` };
  }

  let signatureOk = false;
  try {
    signatureOk = crypto.verify(
      null,
      Buffer.from(canonicalJson(payload)),
      crypto.createPublicKey(key.public_key),
      Buffer.from(att.signature, 'base64'),
    );
  } catch {
    signatureOk = false;
  }
  if (!signatureOk) {
    return { ...claim, status: 'invalid', reason: `signature by ${payload.publisher}/${payload.key_id} does not verify` };
  }

  if (payload.digest !== digest) {
    return { ...claim, status: 'stale', reason: `files changed since ${payload.publisher} signed version ${payload.version}` };
  }

  const issued = Date.parse(payload.issued_at);
  const expires = Date.parse(payload.expires_at);
  if (Number.isNaN(issued) || Number.isNaN(expires)) {
    return { ...claim, status: 'invalid', reason: 'attestation dates are not valid timestamps' };
  }
  if (issued > now.getTime() + CLOCK_SKEW_MS) {
    return { ...claim, status: 'invalid', reason: 'attestation is issued in the future' };
  }
  if (now.getTime() >= expires) {
    return { ...claim, status: 'expired', reason: `attestation by ${payload.publisher} expired at ${payload.expires_at}` };
  }

  return { ...claim, status: 'valid', tier: publisher.tier };
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

// Publisher side: sign the current content digest of a skill directory and
// write skill.attestation.json next to SKILL.md.
function signSkill({ dir, publisher, keyId, privateKeyPem, version, skill, expiresDays = 90, now = new Date() }) {
  if (!publisher || !keyId || !privateKeyPem || !version) {
    throw new Error('publisher, key id, private key and version are required');
  }
  const { digest } = treeDigest(dir);
  const payload = {
    publisher,
    skill: skill || path.basename(path.resolve(dir)),
    version,
    digest,
    key_id: keyId,
    issued_at: now.toISOString(),
    expires_at: new Date(now.getTime() + expiresDays * 24 * 3600 * 1000).toISOString(),
  };
  const signature = crypto
    .sign(null, Buffer.from(canonicalJson(payload)), crypto.createPrivateKey(privateKeyPem))
    .toString('base64');
  const attestation = { schema: 1, payload, signature };
  fs.writeFileSync(path.join(dir, ATTESTATION_FILE), JSON.stringify(attestation, null, 2) + '\n');
  return attestation;
}

module.exports = { verifyAttestation, generateKeyPair, signSkill };
