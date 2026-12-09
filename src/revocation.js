'use strict';

const { readJson, writeJsonAtomic } = require('./util');
const { homeFile } = require('./home');

// A revocation list can only take trust away, never grant it, so an unsigned
// list cannot be used to let a skill in. The worst a forged list can do is
// block skills, which the user sees and can correct.
const KINDS = ['publishers', 'keys', 'digests', 'releases'];

function emptyList() {
  return { schema: 1, publishers: [], keys: [], digests: [], releases: [] };
}

function normalize(raw) {
  const out = emptyList();
  if (!raw || typeof raw !== 'object') return out;
  for (const kind of KINDS) {
    if (Array.isArray(raw[kind])) out[kind] = raw[kind];
  }
  return out;
}

function merge(a, b) {
  const out = emptyList();
  for (const kind of KINDS) out[kind] = [...a[kind], ...b[kind]];
  return out;
}

function localPath(config) {
  return config.revocation.file || homeFile('revocations.json');
}

// status:
//   local  only the local list is configured, and it was read
//   fresh  a remote list is configured and the copy in use is within its TTL
//   stale  a list could not be read or refreshed; revocation cannot be confirmed
async function loadRevocations(config, { now = Date.now(), fetchImpl = globalThis.fetch, allowNetwork = true } = {}) {
  const errors = [];
  let status = 'local';
  let local = emptyList();
  try {
    local = normalize(readJson(localPath(config), emptyList()));
  } catch (err) {
    errors.push(`local revocation list unreadable: ${err.message}`);
    status = 'stale';
  }

  let remote = emptyList();
  const { url, ttl_seconds: ttl, timeout_ms: timeout } = config.revocation;
  if (url) {
    const cacheFile = homeFile('cache', 'revocations-remote.json');
    let cached = null;
    try {
      cached = readJson(cacheFile, null);
    } catch {
      cached = null;
    }
    const cachedFresh = cached && now - Date.parse(cached.fetched_at) < ttl * 1000;
    let remoteStatus = 'stale';
    if (cachedFresh) {
      remote = normalize(cached.list);
      remoteStatus = 'fresh';
    } else if (allowNetwork && typeof fetchImpl === 'function') {
      try {
        const res = await fetchImpl(url, { signal: AbortSignal.timeout(timeout) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        remote = normalize(await res.json());
        writeJsonAtomic(cacheFile, { fetched_at: new Date(now).toISOString(), url, list: remote });
        remoteStatus = 'fresh';
      } catch (err) {
        errors.push(`revocation list fetch failed: ${err.message}`);
        if (cached) remote = normalize(cached.list);
      }
    } else if (cached) {
      remote = normalize(cached.list);
    }
    status = status === 'stale' || remoteStatus === 'stale' ? 'stale' : 'fresh';
  }

  return { list: merge(local, remote), status, errors };
}

function checkRevoked(list, { digest, publisher, key_id: keyId, skill, version }) {
  if (digest && list.digests.includes(digest)) return `content digest ${digest} is revoked`;
  if (publisher && list.publishers.includes(publisher)) return `publisher ${publisher} is revoked`;
  if (keyId && list.keys.includes(keyId)) return `signing key ${keyId} is revoked`;
  for (const r of list.releases) {
    if (!r || r.publisher !== publisher || r.skill !== skill) continue;
    if (!Array.isArray(r.versions) || r.versions.length === 0 || r.versions.includes(version)) {
      return `release ${publisher}/${skill}@${version} is revoked`;
    }
  }
  return null;
}

const ADD_KINDS = { publisher: 'publishers', key: 'keys', digest: 'digests' };

function addLocalRevocation(config, kind, value) {
  const field = ADD_KINDS[kind];
  if (!field) throw new Error(`revocation kind must be one of ${Object.keys(ADD_KINDS).join(', ')}`);
  if (!value) throw new Error('a value to revoke is required');
  const file = localPath(config);
  const list = normalize(readJson(file, emptyList()));
  if (!list[field].includes(value)) list[field].push(value);
  writeJsonAtomic(file, list);
  return list;
}

module.exports = { loadRevocations, checkRevoked, addLocalRevocation, emptyList };
