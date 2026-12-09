'use strict';

const os = require('os');
const path = require('path');

// Read at call time so tests and users can point AGENTBASTION_HOME elsewhere.
function home() {
  return process.env.AGENTBASTION_HOME || path.join(os.homedir(), '.agentbastion');
}

function homeFile(...parts) {
  return path.join(home(), ...parts);
}

function claudeDir() {
  return process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
}

module.exports = { home, homeFile, claudeDir };
