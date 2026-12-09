#!/usr/bin/env node
'use strict';

// Entry point for every Claude Code hook: reads the hook input on stdin and
// prints the hook answer as JSON on stdout. Usage: hook.js <event>
const { dispatch, onError } = require('../src/hooks');

function readStdin() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve('');
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { data += chunk; });
    process.stdin.on('end', () => resolve(data));
  });
}

async function main() {
  const event = process.argv[2];
  const raw = await readStdin();
  let input = {};
  try {
    input = raw ? JSON.parse(raw) : {};
  } catch {
    input = {};
  }
  let out = null;
  try {
    out = await dispatch(event, input);
  } catch (err) {
    process.stderr.write(`agentbastion: ${err && err.stack ? err.stack : err}\n`);
    out = onError(event, input, err);
  }
  if (out) process.stdout.write(JSON.stringify(out));
}

main().then(() => process.exit(0));
