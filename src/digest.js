'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { sha256 } = require('./util');

// The attestation signs the digest, so it cannot be part of it.
const ATTESTATION_FILE = 'skill.attestation.json';
const IGNORED_NAMES = new Set(['.DS_Store']);
const DEFAULT_LIMITS = Object.freeze({ maxFiles: 5000, maxBytes: 64 * 1024 * 1024 });

class DigestLimitError extends Error {}

// Canonical content digest of a skill directory. Every regular file is hashed
// by its relative POSIX path; symbolic links are recorded by their target and
// never followed. Any change to any file changes the digest.
// options.skipNames: names left out at any depth (for example .git when a
// whole repository is scanned).
function treeDigest(root, limits = DEFAULT_LIMITS, options = {}) {
  const stat = fs.lstatSync(root);
  if (!stat.isDirectory()) throw new Error(`not a directory: ${root}`);

  const skipNames = options.skipNames || new Set();
  const entries = [];
  let totalBytes = 0;

  const walk = (dir, rel) => {
    for (const name of fs.readdirSync(dir)) {
      if (IGNORED_NAMES.has(name) || skipNames.has(name)) continue;
      const abs = path.join(dir, name);
      const relPath = rel ? `${rel}/${name}` : name;
      if (relPath === ATTESTATION_FILE) continue;
      const s = fs.lstatSync(abs);
      if (s.isSymbolicLink()) {
        entries.push({ type: 'symlink', path: relPath, target: fs.readlinkSync(abs) });
      } else if (s.isDirectory()) {
        walk(abs, relPath);
      } else if (s.isFile()) {
        totalBytes += s.size;
        if (entries.length >= limits.maxFiles) {
          throw new DigestLimitError(`more than ${limits.maxFiles} files`);
        }
        if (totalBytes > limits.maxBytes) {
          throw new DigestLimitError(`more than ${limits.maxBytes} bytes`);
        }
        entries.push({ type: 'file', path: relPath, size: s.size, sha256: sha256(fs.readFileSync(abs)) });
      } else {
        entries.push({ type: 'other', path: relPath });
      }
    }
  };
  walk(root, '');

  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const hash = crypto.createHash('sha256');
  for (const e of entries) {
    if (e.type === 'file') hash.update(`f\0${e.path}\0${e.sha256}\n`);
    else if (e.type === 'symlink') hash.update(`l\0${e.path}\0${e.target}\n`);
    else hash.update(`o\0${e.path}\n`);
  }
  return { digest: `sha256:${hash.digest('hex')}`, entries };
}

module.exports = { treeDigest, DigestLimitError, ATTESTATION_FILE, DEFAULT_LIMITS };
