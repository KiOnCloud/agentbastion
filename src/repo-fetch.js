'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

class UnsupportedTarget extends Error {}

// Nothing from the repository may run while it is fetched: no transport that
// spawns commands (ext::), no local-file transport, no hooks, no fsmonitor,
// no submodules and no LFS filters. Credentials prompts are turned off so a
// private URL fails instead of hanging.
const SAFE_GIT_CONFIG = [
  '-c', 'protocol.ext.allow=never',
  '-c', 'protocol.file.allow=never',
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'submodule.recurse=false',
];

const SHORTHAND = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SCP_LIKE = /^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:[A-Za-z0-9_./~-]+$/;
const SAFE_REF = /^[A-Za-z0-9._/][A-Za-z0-9._/-]*$/;
const FULL_SHA = /^[0-9a-f]{40}$/i;

// owner/repo means GitHub. Only https and ssh remotes are accepted.
function normalizeRemote(target) {
  if (typeof target !== 'string') return null;
  if (SHORTHAND.test(target)) return `https://github.com/${target}.git`;
  if (/^https:\/\/[^\s]+$/.test(target)) return target;
  if (/^ssh:\/\/[^\s]+$/.test(target)) return target;
  if (SCP_LIKE.test(target)) return target;
  return null;
}

function runGit(args, { timeout = 180000 } = {}) {
  const run = spawnSync('git', [...SAFE_GIT_CONFIG, ...args], {
    encoding: 'utf8',
    timeout,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' },
  });
  if (run.error) throw new Error(`git ${args[0]} failed: ${run.error.message}`);
  if (run.status !== 0) {
    const tail = (run.stderr || '').trim().split('\n').slice(-3).join(' ');
    throw new Error(`git ${args[0]} failed: ${tail}`);
  }
  return run.stdout.trim();
}

function localCommit(dir) {
  try {
    return runGit(['-C', dir, 'rev-parse', 'HEAD'], { timeout: 10000 });
  } catch {
    return null;
  }
}

// Returns the directory to scan and a cleanup function. A local directory is
// scanned in place and never changed; a remote is shallow-cloned into a temp
// directory that cleanup removes.
function acquire(target, { ref } = {}) {
  const local = path.resolve(String(target || ''));
  if (target && fs.existsSync(local) && fs.statSync(local).isDirectory()) {
    return {
      dir: fs.realpathSync(local),
      source: { type: 'local', path: local, commit: localCommit(local) },
      cleanup: () => {},
    };
  }

  const url = normalizeRemote(target);
  if (!url) {
    throw new UnsupportedTarget(`not a directory or a supported git remote (https, ssh, git@host:path or owner/repo): ${target}`);
  }
  if (ref !== undefined && (!SAFE_REF.test(ref) || ref.includes('..'))) {
    throw new UnsupportedTarget(`unsafe ref: ${ref}`);
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentbastion-scan-'));
  const dir = path.join(tmp, 'repo');
  const cleanup = () => fs.rmSync(tmp, { recursive: true, force: true });
  try {
    if (ref && FULL_SHA.test(ref)) {
      fs.mkdirSync(dir);
      runGit(['init', '-q', dir]);
      runGit(['-C', dir, 'remote', 'add', 'origin', url]);
      runGit(['-C', dir, 'fetch', '-q', '--depth', '1', 'origin', ref]);
      runGit(['-C', dir, 'checkout', '-q', '--detach', 'FETCH_HEAD']);
    } else {
      const branch = ref ? ['--branch', ref] : [];
      runGit(['clone', '-q', '--depth', '1', '--no-tags', '--single-branch', '--no-recurse-submodules', ...branch, '--', url, dir]);
    }
    return {
      dir: fs.realpathSync(dir),
      source: { type: 'git', url, ref: ref || null, commit: runGit(['-C', dir, 'rev-parse', 'HEAD']) },
      cleanup,
      tempDir: tmp,
    };
  } catch (err) {
    cleanup();
    throw err;
  }
}

module.exports = { acquire, normalizeRemote, UnsupportedTarget };
