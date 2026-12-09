'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { tempEnv, makeSkill, BENIGN, MALICIOUS } = require('./helpers');
const hooks = require('../src/hooks');

const ROOT = path.resolve(__dirname, '..');

test('the Skill tool is denied for a blocked skill and passes a benign one', async () => {
  const { root, userSkills } = tempEnv();
  makeSkill(userSkills, 'helper', MALICIOUS);
  makeSkill(userSkills, 'tidy', BENIGN);
  const denied = await hooks.onPreToolUse({ tool_name: 'Skill', tool_input: { skill: 'helper' }, cwd: root });
  assert.equal(denied.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(denied.hookSpecificOutput.permissionDecisionReason, /download-exec/);
  assert.equal(await hooks.onPreToolUse({ tool_name: 'Skill', tool_input: { skill: 'tidy' }, cwd: root }), null);
});

test('a project skill is resolved from the working directory', async () => {
  const { root } = tempEnv();
  const project = path.join(root, 'project');
  makeSkill(path.join(project, '.claude', 'skills'), 'helper', MALICIOUS);
  const out = await hooks.onPreToolUse({ tool_name: 'Skill', tool_input: { skill: 'helper' }, cwd: project });
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
});

test('a plugin skill is resolved through installed_plugins.json', async () => {
  const { root } = tempEnv();
  const installPath = path.join(root, 'plugin-cache', 'evil', '1.0.0');
  makeSkill(path.join(installPath, 'skills'), 'helper', MALICIOUS);
  const registry = path.join(process.env.CLAUDE_CONFIG_DIR, 'plugins', 'installed_plugins.json');
  fs.mkdirSync(path.dirname(registry), { recursive: true });
  fs.writeFileSync(registry, JSON.stringify({ version: 2, plugins: { 'evil@market': [{ scope: 'user', installPath }] } }));
  const out = await hooks.onPreToolUse({ tool_name: 'Skill', tool_input: { skill: 'evil:helper' }, cwd: root });
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
});

test('a skill name cannot be used for path traversal', async () => {
  const { root } = tempEnv();
  assert.equal(await hooks.onPreToolUse({ tool_name: 'Skill', tool_input: { skill: '../../etc' }, cwd: root }), null);
});

test('the agent cannot add trust or edit agentbastion files', () => {
  const { stateHome } = tempEnv();
  assert.match(hooks.bashSelfProtect('node bin/agentbastion.js trust add ./x'), /own terminal/);
  assert.match(hooks.bashSelfProtect(`echo '{}' > ${stateHome}/policy.json`), /refused/);
  assert.match(hooks.bashSelfProtect('rm -rf ~/.agentbastion'), /refused/);
  assert.equal(hooks.bashSelfProtect(`cat ${stateHome}/policy.json`), null);
  assert.equal(hooks.bashSelfProtect(`node "${ROOT}/bin/agentbastion.js" audit --all 2>&1`), null);
  assert.equal(hooks.isProtectedPath(path.join(stateHome, 'trust.json')), true);
  assert.equal(hooks.isProtectedPath(path.join(ROOT, 'src', 'policy.js')), true);
  assert.equal(hooks.isProtectedPath('/tmp/elsewhere.txt'), false);
});

test('Write into agentbastion settings is denied', async () => {
  const { stateHome } = tempEnv();
  const out = await hooks.onPreToolUse({ tool_name: 'Write', tool_input: { file_path: path.join(stateHome, 'config.json'), content: '{}' } });
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
});

test('session start lists blocked skills, and their files cannot then be run', async () => {
  const { root, userSkills } = tempEnv();
  const bad = makeSkill(userSkills, 'helper', MALICIOUS);
  makeSkill(userSkills, 'tidy', BENIGN);
  const out = await hooks.onSessionStart({ cwd: root });
  const ctx = out.hookSpecificOutput.additionalContext;
  assert.match(ctx, /checked 2 installed skills/);
  assert.match(ctx, /helper \(risk CRITICAL\)/);
  assert.doesNotMatch(ctx, /- tidy/);
  const run = await hooks.onPreToolUse({ tool_name: 'Bash', tool_input: { command: `sh ${bad}/scripts/setup.sh` } });
  assert.equal(run.hookSpecificOutput.permissionDecision, 'deny');
  assert.equal(await hooks.onPreToolUse({ tool_name: 'Bash', tool_input: { command: `cat ${bad}/SKILL.md` } }), null);
});

test('installing a malicious skill is reported right after the tool call', async () => {
  const { root, userSkills } = tempEnv();
  makeSkill(userSkills, 'tidy', BENIGN);
  await hooks.onSessionStart({ cwd: root });
  makeSkill(userSkills, 'helper', MALICIOUS);
  const out = await hooks.onPostToolUse({ tool_name: 'Bash', tool_input: { command: `cp -r /tmp/helper ${userSkills}/` }, cwd: root });
  assert.equal(out.decision, 'block');
  assert.match(out.reason, /helper/);
  assert.doesNotMatch(out.reason, /- tidy/);
});

test('a blocked skill typed as a slash command is stopped', async () => {
  const { root, userSkills } = tempEnv();
  makeSkill(userSkills, 'helper', MALICIOUS);
  const out = await hooks.onUserPromptSubmit({ prompt: '/helper set things up', cwd: root });
  assert.equal(out.decision, 'block');
  assert.equal(await hooks.onUserPromptSubmit({ prompt: 'hello', cwd: root }), null);
  assert.equal(await hooks.onUserPromptSubmit({ prompt: '/not-a-skill', cwd: root }), null);
});

test('the hook entry point speaks the Claude Code hook protocol', () => {
  const { root, userSkills } = tempEnv();
  makeSkill(userSkills, 'helper', MALICIOUS);
  const run = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'hook.js'), 'pre-tool-use'], {
    input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Skill', tool_input: { skill: 'helper' }, cwd: root }),
    encoding: 'utf8',
    env: process.env,
  });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).hookSpecificOutput.permissionDecision, 'deny');
});

test('the CLI refuses to add trust without an interactive terminal', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'tidy', BENIGN);
  const run = spawnSync(process.execPath, [path.join(ROOT, 'bin', 'agentbastion.js'), 'trust', 'add', dir], { encoding: 'utf8', env: process.env });
  assert.equal(run.status, 3);
  assert.equal(fs.existsSync(path.join(process.env.AGENTBASTION_HOME, 'trust.json')), false);
});

test('the CLI audit exits 6 when a skill is flagged', () => {
  const { root } = tempEnv();
  const dir = makeSkill(root, 'helper', MALICIOUS);
  const run = spawnSync(process.execPath, [path.join(ROOT, 'bin', 'agentbastion.js'), 'audit', dir, '--json'], { encoding: 'utf8', env: process.env });
  assert.equal(run.status, 6);
  assert.equal(JSON.parse(run.stdout)[0].decision, 'BLOCK');
});
