'use strict';

const { sha256, canonicalJson, readJson, writeJsonAtomic } = require('./util');
const { homeFile } = require('./home');

// The cache holds assessments only (static findings and Jev answers), keyed
// by content digest and scanner or provider. Mode, trust, attestation and
// revocation are evaluated fresh on every run and are never cached.
const TTL_MS = 30 * 24 * 3600 * 1000;

function entryPath(keyParts) {
  return homeFile('cache', 'assessments', `${sha256(canonicalJson(keyParts))}.json`);
}

function getCached(keyParts, now = Date.now()) {
  try {
    const data = readJson(entryPath(keyParts), null);
    if (!data || now - Date.parse(data.created_at) > TTL_MS) return null;
    return data.value;
  } catch {
    return null;
  }
}

function putCached(keyParts, value, now = Date.now()) {
  writeJsonAtomic(entryPath(keyParts), { created_at: new Date(now).toISOString(), key: keyParts, value });
}

module.exports = { getCached, putCached, TTL_MS };
