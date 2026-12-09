'use strict';

const { readJson, writeJsonAtomic } = require('./util');
const { homeFile } = require('./home');

// User trust (tier T2) binds one exact content digest. Editing any file of the
// skill changes its digest, so the trust stops applying on its own.
function trustPath() {
  return homeFile('trust.json');
}

function loadTrust() {
  const data = readJson(trustPath(), { schema: 1, entries: [] });
  return { schema: 1, entries: Array.isArray(data.entries) ? data.entries : [] };
}

function findTrust(digest) {
  return loadTrust().entries.find((e) => e.digest === digest) || null;
}

// The id of a static finding a person reviewed and accepted. It is only
// honoured together with the digest it was accepted for.
function findingId(finding) {
  return `${finding.rule}:${finding.file}:${finding.line}`;
}

function addTrust({ digest, skill, dir, reason, acceptedFindings = [] }) {
  if (!digest) throw new Error('digest is required');
  const data = loadTrust();
  data.entries = data.entries.filter((e) => e.digest !== digest);
  const entry = { digest, skill, dir, reason: reason || '', accepted_findings: acceptedFindings, added_at: new Date().toISOString() };
  data.entries.push(entry);
  writeJsonAtomic(trustPath(), data);
  return entry;
}

function revokeTrust(digest) {
  const data = loadTrust();
  const before = data.entries.length;
  data.entries = data.entries.filter((e) => e.digest !== digest);
  writeJsonAtomic(trustPath(), data);
  return before !== data.entries.length;
}

module.exports = { loadTrust, findTrust, addTrust, revokeTrust, findingId };
