'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { classify } = require('./static-scan');
const { SEVERITIES } = require('./util');

// Secrets are replaced before any excerpt leaves the machine.
const REDACTIONS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED]'],
  [/\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, '[REDACTED]'],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, '[REDACTED]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[REDACTED]'],
  [/((?:api[_-]?key|token|secret|password|passwd)["']?\s*[:=]\s*["']?)[^\s"']{8,}/gi, '$1[REDACTED]'],
];

function redact(text) {
  return REDACTIONS.reduce((acc, [re, replacement]) => acc.replace(re, replacement), text);
}

function buildRequest({ root, skill, digest, entries, staticResult, maxBytes }) {
  let budget = maxBytes;
  let complete = true;
  const files = [];
  for (const entry of entries) {
    if (entry.type !== 'file') continue;
    const buf = fs.readFileSync(path.join(root, entry.path));
    if (buf.subarray(0, 8000).includes(0)) continue;
    const text = buf.toString('utf8');
    const fileClass = classify(entry.path, text.slice(0, 2));
    if (fileClass === 'other') continue;
    if (budget <= 0) {
      complete = false;
      break;
    }
    const clean = redact(text);
    const part = clean.slice(0, budget);
    if (part.length < clean.length) complete = false;
    budget -= part.length;
    files.push({ path: entry.path, class: fileClass, excerpt: part });
  }
  return {
    schema: 1,
    skill,
    digest,
    static_findings: staticResult.findings.map(({ rule, severity, file, line }) => ({ rule, severity, file, line })),
    files,
    complete,
  };
}

// Runs the configured provider command (an argv array, never a shell string)
// with the request on stdin. The provider answers on stdout:
//   { "risk": "LOW|MEDIUM|HIGH|CRITICAL", "findings": [...], "complete": true }
// Any failure or malformed answer yields no assessment, never a LOW one.
function runSemantic({ config, root, skill, digest, entries, staticResult }) {
  const sem = config.semantic;
  if (!sem.enabled) return { status: 'disabled' };
  if (!Array.isArray(sem.command) || sem.command.length === 0 || !sem.command.every((p) => typeof p === 'string')) {
    return { status: 'failed', reason: 'semantic.command must be a non-empty array of strings' };
  }

  const request = buildRequest({ root, skill, digest, entries, staticResult, maxBytes: sem.max_excerpt_bytes });
  const run = spawnSync(sem.command[0], sem.command.slice(1), {
    input: JSON.stringify(request),
    encoding: 'utf8',
    timeout: sem.timeout_ms,
    maxBuffer: 1024 * 1024,
  });
  if (run.error) return { status: 'failed', reason: run.error.message };
  if (run.status !== 0) return { status: 'failed', reason: `provider exited with ${run.status}: ${(run.stderr || '').trim().slice(0, 200)}` };

  let answer;
  try {
    answer = JSON.parse(run.stdout);
  } catch {
    return { status: 'failed', reason: 'provider answer is not JSON' };
  }
  if (!answer || !SEVERITIES.includes(answer.risk)) {
    return { status: 'failed', reason: 'provider answer has no valid risk' };
  }
  const findings = Array.isArray(answer.findings)
    ? answer.findings
      .filter((f) => f && SEVERITIES.includes(f.severity) && typeof f.message === 'string')
      .map((f) => ({ severity: f.severity, message: f.message.slice(0, 300), file: typeof f.file === 'string' ? f.file : undefined }))
    : [];
  return {
    status: 'ok',
    risk: answer.risk,
    findings,
    complete: request.complete && answer.complete !== false,
    provider: sem.command.join(' '),
  };
}

module.exports = { runSemantic, redact, buildRequest };
