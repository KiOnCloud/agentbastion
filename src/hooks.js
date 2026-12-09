'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { home } = require('./home');
const { severityRank } = require('./util');
const { loadMode } = require('./policy');
const { resolveSkill } = require('./resolve');
const { evaluateSkill, auditInstalled, loadState, saveStateEntries } = require('./engine');
const { summarize } = require('./report');

const FILE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const MAX_LISTED = 15;

function pluginRoot() {
  return path.resolve(process.env.CLAUDE_PLUGIN_ROOT || path.join(__dirname, '..'));
}

function realOrSelf(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return p;
  }
}

function expandHome(p) {
  if (p === '~') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  return p;
}

function within(child, root) {
  return child === root || child.startsWith(root + path.sep);
}

// agentbastion's own settings and code are off limits to the agent: a skill
// that convinced the agent to edit them could switch the guard off.
function isProtectedPath(p, cwd) {
  const abs = path.resolve(cwd || process.cwd(), expandHome(String(p)));
  // The file may not exist yet, so resolve its parent directory instead.
  const real = path.join(realOrSelf(path.dirname(abs)), path.basename(abs));
  return [home(), pluginRoot()].some((root) => {
    const r = realOrSelf(root);
    return within(abs, root) || within(real, r);
  });
}

const TRUST_RAISING_CLI = /agentbastion(\.js)?["']?\s+(trust\s+add|publisher\s+add)\b/;
const PLAIN_CLI_CALL = /^\s*node\s+("[^"]*agentbastion\.js"|'[^']*agentbastion\.js'|\S*agentbastion\.js)(\s+[^;&|<>`$()]*)?$/;
const MODIFYING = /(^|[\s;&|(`])(rm|mv|cp|tee|truncate|dd|ln|chmod|chown|install|rsync|unlink|shred|python3?|node|ruby|perl|osascript|sed\s+-i)\b|>/;

function bashSelfProtect(command) {
  if (TRUST_RAISING_CLI.test(command)) {
    return 'agentbastion: adding trust or a trusted publisher only works from your own terminal, not through the agent.';
  }
  const cmd = command.replace(/\s2>&1\b/g, ' ');
  if (PLAIN_CLI_CALL.test(cmd)) return null;
  const refs = [home(), '~/.agentbastion', '$HOME/.agentbastion', '${HOME}/.agentbastion', pluginRoot()];
  if (refs.some((r) => cmd.includes(r)) && MODIFYING.test(cmd)) {
    return "agentbastion: commands that modify agentbastion's own settings or code are refused. Change them from your own terminal.";
  }
  return null;
}

const INSPECT_ONLY = /^\s*(rm|trash|ls|cat|head|tail|less|grep|wc|file|shasum|stat|diff)\b[^;&|`$()<>]*$/;

function blockedSkillReferenced(command) {
  if (INSPECT_ONLY.test(command)) return null;
  const state = loadState();
  const homeDir = os.homedir();
  for (const [dir, entry] of Object.entries(state.skills)) {
    if (entry.decision !== 'BLOCK') continue;
    for (const p of entry.paths && entry.paths.length ? entry.paths : [dir]) {
      const variants = [p, p.replace(homeDir, '~'), p.replace(homeDir, '$HOME')];
      if (variants.some((v) => command.includes(v))) return { name: entry.name, dir };
    }
  }
  return null;
}

function permission(decision, reason) {
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason } };
}

function forDecision(result) {
  if (result.decision === 'BLOCK') return permission('deny', summarize(result));
  if (result.decision === 'REVIEW') return permission('ask', summarize(result));
  // Advisory mode lets risky skills through; still tell the person.
  if (['HIGH', 'CRITICAL'].includes(result.risk)) return { systemMessage: summarize(result) };
  return null;
}

async function onPreToolUse(input) {
  const tool = input.tool_name;
  const toolInput = input.tool_input || {};

  if (tool === 'Skill') {
    const name = toolInput.skill || toolInput.name || toolInput.command;
    const located = resolveSkill(name, input.cwd);
    if (!located) {
      if (loadMode().mode === 'strict') {
        return permission('ask', `agentbastion: skill "${name}" was not found on disk, so it cannot be verified (strict mode).`);
      }
      return null;
    }
    const result = await evaluateSkill(located.dir, { name: located.name, path: located.path, source: 'skill-tool' });
    saveStateEntries([result]);
    return forDecision(result);
  }

  if (tool === 'Bash') {
    const command = String(toolInput.command || '');
    const selfProtect = bashSelfProtect(command);
    if (selfProtect) return permission('deny', selfProtect);
    const blocked = blockedSkillReferenced(command);
    if (blocked) {
      return permission('deny', `agentbastion: skill "${blocked.name}" is blocked, so its files cannot be run. Inspect it with Read, or remove it.`);
    }
    return null;
  }

  if (FILE_TOOLS.has(tool)) {
    const target = toolInput.file_path || toolInput.notebook_path;
    if (target && isProtectedPath(target, input.cwd)) {
      return permission('deny', `agentbastion: ${target} belongs to agentbastion and cannot be changed by the agent. Change it from your own terminal.`);
    }
  }
  return null;
}

function listing(results) {
  const block = results.filter((r) => r.decision === 'BLOCK');
  const review = results.filter((r) => r.decision === 'REVIEW');
  const line = (r) => {
    const findings = ((r.static && r.static.findings) || []).filter((f) => !f.accepted);
    const top = findings.slice().sort((a, b) => severityRank(b.severity) - severityRank(a.severity))[0];
    const why = r.reasons[0] || (top ? `${top.rule} in ${top.file}` : '');
    return `- ${r.skill} (risk ${r.risk}): ${why}`;
  };
  const parts = [];
  if (block.length) {
    parts.push('Do not use these skills or run their files; they are blocked:');
    parts.push(...block.slice(0, MAX_LISTED).map(line));
    if (block.length > MAX_LISTED) parts.push(`- and ${block.length - MAX_LISTED} more`);
  }
  if (review.length) {
    parts.push("These skills need the user's confirmation before you follow them; show the user why:");
    parts.push(...review.slice(0, MAX_LISTED).map(line));
    if (review.length > MAX_LISTED) parts.push(`- and ${review.length - MAX_LISTED} more`);
  }
  return parts.join('\n');
}

async function onSessionStart(input) {
  const results = await auditInstalled({ cwd: input.cwd, semanticCacheOnly: true, source: 'session-start', record: 'flagged' });
  saveStateEntries(results, { replace: true });
  const flagged = results.filter((r) => r.decision !== 'ALLOW');
  if (!flagged.length) return null;
  const mode = results[0] ? results[0].mode : loadMode().mode;
  return {
    hookSpecificOutput: {
      hookEventName: 'SessionStart',
      additionalContext: `agentbastion checked ${results.length} installed skills (${mode} mode).\n${listing(results)}`,
    },
  };
}

const SKILL_PATH_HINT = /skills|\.claude\/plugins/;

// Installing a skill is just files landing in a skills directory, so after
// any tool call that may have done that, re-check what changed.
async function onPostToolUse(input) {
  const toolInput = input.tool_input || {};
  const text = String(toolInput.command || toolInput.file_path || '');
  if (!SKILL_PATH_HINT.test(text)) return null;
  const before = loadState();
  const results = await auditInstalled({ cwd: input.cwd, semanticCacheOnly: true, source: 'post-tool-use', record: 'flagged' });
  saveStateEntries(results, { replace: true });
  const changed = results.filter((r) => !before.skills[r.dir] || before.skills[r.dir].digest !== r.digest);
  const flagged = changed.filter((r) => r.decision !== 'ALLOW');
  if (!flagged.length) return null;
  const message = `agentbastion checked newly installed or changed skills.\n${listing(flagged)}\nTell the user which skills were flagged and why.`;
  const out = { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: message } };
  if (flagged.some((r) => r.decision === 'BLOCK')) {
    out.decision = 'block';
    out.reason = message;
  }
  return out;
}

const SLASH = /^\s*\/([A-Za-z0-9._:-]+)/;

// A skill typed as /name is loaded without the Skill tool, so check it here.
async function onUserPromptSubmit(input) {
  const match = SLASH.exec(String(input.prompt || ''));
  if (!match) return null;
  const located = resolveSkill(match[1], input.cwd);
  if (!located) return null;
  const result = await evaluateSkill(located.dir, { name: located.name, path: located.path, source: 'slash-command' });
  saveStateEntries([result]);
  if (result.decision === 'BLOCK') return { decision: 'block', reason: summarize(result) };
  if (result.decision === 'REVIEW') {
    return {
      hookSpecificOutput: {
        hookEventName: 'UserPromptSubmit',
        additionalContext: `${summarize(result)}\nBefore following this skill, show the user these findings and ask them to confirm.`,
      },
    };
  }
  return null;
}

const HANDLERS = {
  'pre-tool-use': onPreToolUse,
  'session-start': onSessionStart,
  'post-tool-use': onPostToolUse,
  'user-prompt-submit': onUserPromptSubmit,
};

async function dispatch(event, input) {
  const handler = HANDLERS[event];
  if (!handler) throw new Error(`unknown hook event ${event}`);
  return handler(input);
}

// When the guard itself fails, strict mode refuses the skill; the other
// modes let the call through and report the error on stderr.
function onError(event, input) {
  if (event === 'pre-tool-use' && input.tool_name === 'Skill' && loadMode().mode === 'strict') {
    return permission('deny', 'agentbastion could not verify this skill (strict mode). Run the audit from your terminal for details.');
  }
  return null;
}

module.exports = {
  dispatch,
  onError,
  onPreToolUse,
  onSessionStart,
  onPostToolUse,
  onUserPromptSubmit,
  bashSelfProtect,
  isProtectedPath,
};
