'use strict';

const { readJson, writeJsonAtomic, appendJsonl } = require('./util');
const { homeFile } = require('./home');

const MODES = ['advisory', 'guarded', 'strict'];
const MODE_RANK = { advisory: 0, guarded: 1, strict: 2 };
const DEFAULT_MODE = 'guarded';

// risk -> decision for each mode. Revoked or tampered skills skip this table
// and are blocked in every mode.
const MATRIX = {
  advisory: { LOW: 'ALLOW', UNKNOWN: 'ALLOW', MEDIUM: 'ALLOW', HIGH: 'ALLOW', CRITICAL: 'REVIEW' },
  guarded: { LOW: 'ALLOW', UNKNOWN: 'ALLOW', MEDIUM: 'ALLOW', HIGH: 'REVIEW', CRITICAL: 'BLOCK' },
  strict: { LOW: 'ALLOW', UNKNOWN: 'REVIEW', MEDIUM: 'REVIEW', HIGH: 'BLOCK', CRITICAL: 'BLOCK' },
};

class ConfirmationRequired extends Error {}

function policyPath() {
  return homeFile('policy.json');
}

// An unreadable policy fails closed to strict.
function loadMode() {
  try {
    const data = readJson(policyPath(), null);
    if (data === null) return { mode: DEFAULT_MODE, source: 'default' };
    if (!MODES.includes(data.mode)) throw new Error(`unknown mode ${JSON.stringify(data.mode)}`);
    return { mode: data.mode, source: 'policy' };
  } catch (err) {
    return { mode: 'strict', source: 'fail-closed', error: `policy.json unreadable: ${err.message}` };
  }
}

// Raising the mode applies at once. Lowering it needs the person at an
// interactive terminal; agents and scripts cannot lower it.
function setMode(mode, { interactiveConfirmed = false } = {}) {
  if (!MODES.includes(mode)) throw new Error(`mode must be one of ${MODES.join(', ')}`);
  const current = loadMode().mode;
  if (MODE_RANK[mode] < MODE_RANK[current] && !interactiveConfirmed) {
    throw new ConfirmationRequired(`lowering the mode from ${current} to ${mode} needs confirmation at an interactive terminal`);
  }
  writeJsonAtomic(policyPath(), { mode });
  appendJsonl(homeFile('audit.jsonl'), { at: new Date().toISOString(), event: 'policy.mode', from: current, to: mode });
  return { from: current, to: mode };
}

function decide(mode, risk, hardBlock) {
  if (hardBlock) return 'BLOCK';
  const row = MATRIX[mode] || MATRIX.strict;
  return row[risk] || 'REVIEW';
}

function isLowering(from, to) {
  return MODE_RANK[to] < MODE_RANK[from];
}

module.exports = { MODES, DEFAULT_MODE, MATRIX, loadMode, setMode, decide, isLowering, ConfirmationRequired };
