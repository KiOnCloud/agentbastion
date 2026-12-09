'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// Stable JSON: object keys sorted, undefined values dropped. Used for
// signatures and cache keys, so the same value always serialises the same way.
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  return '{' + Object.keys(value)
    .sort()
    .filter((k) => value[k] !== undefined)
    .map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k]))
    .join(',') + '}';
}

// Missing file returns the fallback; an unreadable or corrupt file throws so
// callers can decide whether to fail closed.
function readJson(file, fallback) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return fallback;
    throw err;
  }
  return JSON.parse(text);
}

function writeJsonAtomic(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, file);
}

const ROTATE_BYTES = 2 * 1024 * 1024;

function appendJsonl(file, record) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  try {
    if (fs.statSync(file).size > ROTATE_BYTES) fs.renameSync(file, `${file}.1`);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  fs.appendFileSync(file, JSON.stringify(record) + '\n', { mode: 0o600 });
}

const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function severityRank(severity) {
  return SEVERITIES.indexOf(severity);
}

function maxSeverity(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  return severityRank(a) >= severityRank(b) ? a : b;
}

module.exports = {
  sha256,
  canonicalJson,
  readJson,
  writeJsonAtomic,
  appendJsonl,
  SEVERITIES,
  severityRank,
  maxSeverity,
};
