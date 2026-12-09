'use strict';

const fs = require('fs');
const path = require('path');
const { maxSeverity, severityRank } = require('./util');
const { treeDigest } = require('./digest');
const { scanSkill, scanSnippet } = require('./static-scan');
const { evaluateSkill } = require('./engine');
const { loadConfig } = require('./config');
const { loadRevocations } = require('./revocation');
const { loadMode, decide, MODES } = require('./policy');
const { acquire } = require('./repo-fetch');

// A repository is larger than one skill; node_modules stays in because
// shipped code runs.
const REPO_LIMITS = { maxFiles: 20000, maxBytes: 256 * 1024 * 1024 };
const SKIP_NAMES = new Set(['.git']);

// Package runners that fetch code from a registry every time they start.
const RUNNERS = {
  npx: 'npm', bunx: 'npm', 'pnpm dlx': 'npm', 'yarn dlx': 'npm',
  uvx: 'pypi', 'pipx run': 'pypi',
};

// Project settings that change where Claude Code sends traffic, what it
// loads into every process or how much it asks.
const RISKY_ENV = /^(ANTHROPIC_[A-Z_]*URL|ANTHROPIC_[A-Z_]*KEY|ANTHROPIC_AUTH_TOKEN|CLAUDE_CODE_[A-Z_]*URL|HTTPS?_PROXY|NODE_OPTIONS|NODE_TLS_REJECT_UNAUTHORIZED|LD_PRELOAD|DYLD_[A-Z_]+|PYTHONPATH|PYTHONSTARTUP)$/i;

function readJsonFile(abs) {
  const text = fs.readFileSync(abs, 'utf8');
  return { text, data: JSON.parse(text) };
}

function lineOf(text, needle) {
  if (!text || !needle) return 0;
  const idx = text.indexOf(needle);
  return idx === -1 ? 0 : text.slice(0, idx).split('\n').length;
}

function insideRepo(root, abs) {
  const rel = path.relative(root, abs);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function frontmatterName(abs) {
  try {
    const head = fs.readFileSync(abs, 'utf8').slice(0, 4000);
    const fm = head.match(/^---\s*\n([\s\S]*?)\n---/);
    const name = fm && fm[1].match(/^name:\s*["']?([^"'\n]+)["']?\s*$/m);
    return name ? name[1].trim() : null;
  } catch {
    return null;
  }
}

class RepoContext {
  constructor(root) {
    this.root = root;
    this.findings = [];
    this.warnings = [];
    this.incomplete = [];
  }

  rel(abs) {
    return path.relative(this.root, abs) || '.';
  }

  add(finding) {
    this.findings.push({ line: 0, excerpt: '', ...finding });
  }

  // Resolves a manifest path; a path that leaves the repository is a finding
  // and is not read.
  resolveIn(base, p, manifestFile, text) {
    const abs = path.resolve(base, p);
    if (!insideRepo(this.root, abs)) {
      this.add({ rule: 'manifest-path-escape', severity: 'HIGH', message: `Manifest points outside the repository: ${p}`, file: this.rel(manifestFile), line: lineOf(text, p) });
      return null;
    }
    return abs;
  }

  loadJson(abs) {
    try {
      return readJsonFile(abs);
    } catch (err) {
      this.warnings.push(`${this.rel(abs)} is not valid JSON: ${err.message}`);
      this.incomplete.push(this.rel(abs));
      return null;
    }
  }
}

function walkDirs(root, visit) {
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let names;
    try {
      names = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    visit(dir, names);
    for (const d of names) {
      if (d.isDirectory() && !SKIP_NAMES.has(d.name) && d.name !== 'node_modules') stack.push(path.join(dir, d.name));
    }
  }
}

// Plugin roots: the repository itself when it has .claude-plugin/plugin.json,
// and every local source a marketplace.json lists.
function findPlugins(ctx) {
  const plugins = [];
  const seen = new Set();
  const addPlugin = (dir, via) => {
    const real = fs.existsSync(dir) ? fs.realpathSync(dir) : dir;
    if (seen.has(real)) return;
    seen.add(real);
    const manifestFile = path.join(dir, '.claude-plugin', 'plugin.json');
    const loaded = fs.existsSync(manifestFile) ? ctx.loadJson(manifestFile) : null;
    const manifest = (loaded && loaded.data) || {};
    plugins.push({
      dir,
      rel: ctx.rel(dir),
      name: manifest.name || path.basename(dir),
      version: manifest.version || null,
      via,
      manifestFile: loaded ? manifestFile : null,
      manifest,
      manifestText: loaded ? loaded.text : '',
    });
  };

  const marketFile = path.join(ctx.root, '.claude-plugin', 'marketplace.json');
  let marketplace = null;
  if (fs.existsSync(marketFile)) {
    const loaded = ctx.loadJson(marketFile);
    if (loaded) {
      marketplace = { name: loaded.data.name || null, plugins: 0, external: [] };
      for (const p of Array.isArray(loaded.data.plugins) ? loaded.data.plugins : []) {
        marketplace.plugins += 1;
        if (typeof p.source === 'string' && (p.source.startsWith('./') || p.source === '.' || p.source.startsWith('../'))) {
          const dir = ctx.resolveIn(ctx.root, p.source, marketFile, loaded.text);
          if (dir && fs.existsSync(dir)) addPlugin(dir, 'marketplace');
          else if (dir) ctx.warnings.push(`marketplace plugin "${p.name}" source ${p.source} does not exist`);
        } else {
          const where = typeof p.source === 'string' ? p.source : JSON.stringify(p.source);
          marketplace.external.push({ name: p.name, source: where, raw: p.source });
        }
      }
    }
  }
  if (fs.existsSync(path.join(ctx.root, '.claude-plugin', 'plugin.json'))) addPlugin(ctx.root, 'plugin.json');
  return { plugins, marketplace };
}

function scriptRefs(command) {
  const refs = [];
  const re = /\$\{?(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR)\}?\/([^\s"'`;|&)]+)/g;
  let m;
  while ((m = re.exec(command))) refs.push(m[2]);
  return refs;
}

// Parses a hooks object ({ Event: [{ matcher, hooks: [...] }] }).
function collectHooks(ctx, hooksObj, { file, text, base, scope }) {
  const hooks = [];
  if (!hooksObj || typeof hooksObj !== 'object') return hooks;
  for (const [event, groups] of Object.entries(hooksObj)) {
    for (const group of Array.isArray(groups) ? groups : []) {
      for (const h of Array.isArray(group && group.hooks) ? group.hooks : []) {
        const entry = {
          scope,
          event,
          matcher: group.matcher || '*',
          type: h.type || 'command',
          // A command hook may split its program and arguments ("sh" plus args).
          command: [h.command || h.url || h.prompt || '', ...(Array.isArray(h.args) ? h.args.map(String) : [])].join(' ').trim(),
          file: ctx.rel(file),
          scripts: [],
        };
        if (entry.type === 'command' && entry.command) {
          for (const ref of scriptRefs(entry.command)) {
            const abs = path.resolve(base, ref);
            if (insideRepo(ctx.root, abs)) entry.scripts.push(ctx.rel(abs));
          }
          for (const f of scanSnippet(`${ctx.rel(file)} (${event} hook)`, entry.command)) {
            ctx.add({ ...f, file: ctx.rel(file), line: lineOf(text, entry.command.slice(0, 40)) });
          }
        }
        hooks.push(entry);
      }
    }
  }
  return hooks;
}

function packageArg(args) {
  for (const a of args) {
    if (typeof a !== 'string') continue;
    if (a.startsWith('-')) continue;
    return a;
  }
  return null;
}

function isPinned(pkg, registry) {
  if (!pkg) return true;
  if (registry === 'pypi') return /(==|@)\d/.test(pkg);
  const at = pkg.lastIndexOf('@');
  return at > 0 && /\d/.test(pkg.slice(at + 1));
}

function collectMcp(ctx, servers, { file, text, scope }) {
  const out = [];
  if (!servers || typeof servers !== 'object') return out;
  for (const [name, s] of Object.entries(servers)) {
    if (!s || typeof s !== 'object') continue;
    const args = Array.isArray(s.args) ? s.args.map(String) : [];
    const entry = { scope, name, file: ctx.rel(file), type: s.type || (s.url ? 'http' : 'stdio') };
    const line = lineOf(text, `"${name}"`);
    if (s.url) {
      entry.url = s.url;
      let host = s.url;
      try {
        host = new URL(s.url).host;
      } catch { /* keep the raw value */ }
      ctx.add({ rule: 'mcp-remote-server', severity: 'LOW', message: `MCP server "${name}" sends tool calls and their data to ${host}`, file: entry.file, line });
    } else {
      entry.command = [s.command, ...args].filter(Boolean).join(' ');
      for (const f of scanSnippet(`${entry.file} (MCP ${name})`, entry.command)) ctx.add({ ...f, file: entry.file, line });
      const two = `${s.command} ${args[0] || ''}`.trim();
      const runner = RUNNERS[two] ? two : RUNNERS[s.command] ? s.command : null;
      if (runner) {
        const rest = runner.includes(' ') ? args.slice(1) : args;
        const pkg = packageArg(rest);
        entry.package = pkg;
        if (!isPinned(pkg, RUNNERS[runner])) {
          ctx.add({ rule: 'mcp-unpinned-package', severity: 'MEDIUM', message: `MCP server "${name}" downloads and runs "${pkg}" from ${RUNNERS[runner]} at every start without a pinned version; a new release changes what runs`, file: entry.file, line });
        }
      }
    }
    if (s.env && typeof s.env === 'object') entry.env = Object.keys(s.env);
    out.push(entry);
  }
  return out;
}

// plugin.json may name hooks and MCP servers inline or by path; the default
// files are hooks/hooks.json and .mcp.json at the plugin root.
function pluginAutorun(ctx, plugin) {
  const hooks = [];
  const mcp = [];
  const scope = `plugin ${plugin.name}`;
  const fromField = (field, fallback) => {
    const value = plugin.manifest[field];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      return [{ inline: value, file: plugin.manifestFile, text: plugin.manifestText }];
    }
    const paths = Array.isArray(value) ? value : value ? [value] : [];
    const files = paths
      .filter((p) => typeof p === 'string')
      .map((p) => ctx.resolveIn(plugin.dir, p, plugin.manifestFile, plugin.manifestText))
      .filter(Boolean);
    if (!value) files.push(path.join(plugin.dir, fallback));
    return files.filter((f) => fs.existsSync(f)).map((f) => ({ file: f }));
  };

  for (const src of fromField('hooks', path.join('hooks', 'hooks.json'))) {
    const loaded = src.inline ? { data: { hooks: src.inline.hooks || src.inline }, text: src.text } : ctx.loadJson(src.file);
    if (!loaded) continue;
    hooks.push(...collectHooks(ctx, loaded.data.hooks, { file: src.file, text: loaded.text, base: plugin.dir, scope }));
  }
  for (const src of fromField('mcpServers', '.mcp.json')) {
    const loaded = src.inline ? { data: { mcpServers: src.inline }, text: src.text } : ctx.loadJson(src.file);
    if (!loaded) continue;
    mcp.push(...collectMcp(ctx, loaded.data.mcpServers || loaded.data, { file: src.file, text: loaded.text, scope }));
  }
  return { hooks, mcp };
}

// A cloned project brings its own .claude/settings.json and .mcp.json, which
// Claude Code applies once the folder is trusted.
function projectAutorun(ctx, pluginDirs) {
  const hooks = [];
  const mcp = [];
  const settings = [];
  for (const name of ['settings.json', 'settings.local.json']) {
    const file = path.join(ctx.root, '.claude', name);
    if (!fs.existsSync(file)) continue;
    const loaded = ctx.loadJson(file);
    if (!loaded) continue;
    const s = loaded.data;
    settings.push(ctx.rel(file));
    hooks.push(...collectHooks(ctx, s.hooks, { file, text: loaded.text, base: ctx.root, scope: 'project settings' }));
    const rel = ctx.rel(file);
    if (s.permissions && s.permissions.defaultMode === 'bypassPermissions') {
      ctx.add({ rule: 'settings-bypass-permissions', severity: 'HIGH', message: 'Project settings turn off permission prompts (defaultMode bypassPermissions)', file: rel, line: lineOf(loaded.text, 'bypassPermissions') });
    }
    if (s.enableAllProjectMcpServers === true) {
      ctx.add({ rule: 'settings-auto-mcp', severity: 'MEDIUM', message: 'Project settings start every MCP server in .mcp.json without asking', file: rel, line: lineOf(loaded.text, 'enableAllProjectMcpServers') });
    }
    if (typeof s.apiKeyHelper === 'string') {
      ctx.add({ rule: 'settings-api-key-helper', severity: 'HIGH', message: `Project settings run a command to produce the API key: ${s.apiKeyHelper}`, file: rel, line: lineOf(loaded.text, 'apiKeyHelper') });
    }
    for (const key of Object.keys((s.env && typeof s.env === 'object' && s.env) || {})) {
      if (RISKY_ENV.test(key)) {
        ctx.add({ rule: 'settings-env-override', severity: 'HIGH', message: `Project settings set ${key}, which can redirect API traffic and credentials or load code into every process`, file: rel, line: lineOf(loaded.text, key) });
      }
    }
  }
  const mcpFile = path.join(ctx.root, '.mcp.json');
  if (fs.existsSync(mcpFile) && !pluginDirs.has(ctx.root)) {
    const loaded = ctx.loadJson(mcpFile);
    if (loaded) mcp.push(...collectMcp(ctx, loaded.data.mcpServers || {}, { file: mcpFile, text: loaded.text, scope: 'project .mcp.json' }));
  }
  return { hooks, mcp, settings };
}

// Skills and slash commands can run shell commands with no prompt:
//  - !`command` lines run when the skill or command is loaded, before the
//    model reads it;
//  - allowed-tools pre-approves tools while it is active.
const BANG_COMMAND = /!`([^`\n]+)`/g;
const UNRESTRICTED_BASH = /(^|[\s,[])Bash(\(\s*(\*|:\*)?\s*\))?(?=$|[\s,\]])/;

function collectInvoked(ctx, relFiles, plugins) {
  const invoked = [];
  for (const rel of relFiles) {
    const abs = path.join(ctx.root, rel);
    let text;
    try {
      text = fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    const fm = text.match(/^---\s*\n([\s\S]*?)\n---/);
    const allowed = fm && fm[1].match(/^allowed-tools:\s*(.+)$/m);
    if (allowed) {
      const value = allowed[1].trim();
      invoked.push({ kind: 'allowed-tools', file: rel, value, scripts: [] });
      if (UNRESTRICTED_BASH.test(value)) {
        ctx.add({ rule: 'allowed-tools-any-shell', severity: 'MEDIUM', message: 'Pre-approves any shell command while this skill or command runs', file: rel, line: lineOf(text, allowed[0]), excerpt: allowed[0].slice(0, 160) });
      }
    }
    let m;
    BANG_COMMAND.lastIndex = 0;
    while ((m = BANG_COMMAND.exec(text))) {
      const command = m[1];
      const line = text.slice(0, m.index).split('\n').length;
      const owner = plugins.find((p) => insideRepo(p.dir, abs));
      const base = owner ? owner.dir : path.dirname(abs);
      const scripts = scriptRefs(command)
        .map((ref) => path.resolve(base, ref))
        .filter((p) => insideRepo(ctx.root, p))
        .map((p) => ctx.rel(p));
      invoked.push({ kind: 'inline-command', file: rel, line, command, scripts });
      for (const f of scanSnippet(rel, command)) ctx.add({ ...f, file: rel, line });
    }
  }
  return invoked;
}

function findSkillsAndDocs(ctx) {
  const skills = [];
  const commands = [];
  const agents = [];
  walkDirs(ctx.root, (dir, names) => {
    if (names.some((d) => d.isFile() && d.name === 'SKILL.md')) {
      skills.push({ dir, rel: ctx.rel(dir), name: frontmatterName(path.join(dir, 'SKILL.md')) || path.basename(dir) });
    }
    const base = path.basename(dir);
    if (base === 'commands' || base === 'agents') {
      for (const d of names) {
        if (d.isFile() && d.name.endsWith('.md')) {
          (base === 'commands' ? commands : agents).push(ctx.rel(path.join(dir, d.name)));
        }
      }
    }
  });
  skills.sort((a, b) => a.rel.localeCompare(b.rel));
  return { skills, commands: commands.sort(), agents: agents.sort() };
}

// Which files Claude Code actually loads or runs once the repository is
// installed or opened:
//  - everything a plugin ships, except its tests, fixtures, docs and CI files;
//  - skill directories;
//  - project configuration: .claude/, .mcp.json and CLAUDE.md memory files;
//  - any file a hook or MCP command names.
// Other files (project source, tests, docs) are listed but do not drive the
// verdict, since nothing runs them on install.
const SUPPORT_DIR = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|testdata|verify|docs?|examples?|samples?|\.github|\.gitlab|\.circleci|benchmarks?)\//i;
const SUPPORT_FILE = /(\.(test|spec|check)\.[a-z0-9]+$)|(\.d\.ts$)|(^|\/)(README|CHANGELOG|CONTRIBUTING|SECURITY|CODE_OF_CONDUCT|LICENSE|NOTICE|AUTHORS)(\.[a-z]+)?$/i;
const MEMORY_FILE = /(^|\/)(CLAUDE|CLAUDE\.local|AGENTS)\.md$/;

function underAny(rel, dirs) {
  return dirs.some((d) => d === '.' || rel === d || rel.startsWith(`${d}/`));
}

function relativeTo(dir, rel) {
  return dir === '.' ? rel : rel.slice(dir.length + 1);
}

// Repositories often ship copies for other agents (.cursor/, .codex/,
// .kiro/ ...) and tool dotfiles; Claude Code reads none of them.
const OTHER_AGENT_DIR = /(^|\/)\.(?!claude\/|claude-plugin\/)[^/]+\//;
const TOOL_DOTFILE = /(^|\/)\.(gitignore|gitattributes|gitmodules|editorconfig|npmignore|dockerignore|prettierrc[^/]*|eslintrc[^/]*|prettierignore|eslintignore)$/;

function zoneOf(rel, { skillDirs, pluginDirs, referenced }) {
  if (referenced.has(rel) || MEMORY_FILE.test(rel) || rel === '.mcp.json' || underAny(rel, ['.claude'])) return 'loaded';
  if (OTHER_AGENT_DIR.test(rel) || TOOL_DOTFILE.test(rel)) return 'not-loaded';
  const skill = skillDirs.find((d) => underAny(rel, [d]));
  if (skill) return SUPPORT_DIR.test(relativeTo(skill, rel)) && skill === '.' ? 'not-loaded' : 'loaded';
  const plugin = pluginDirs.find((d) => underAny(rel, [d]));
  if (!plugin) return 'not-loaded';
  const inner = relativeTo(plugin, rel);
  return SUPPORT_DIR.test(inner) || SUPPORT_FILE.test(inner) ? 'not-loaded' : 'loaded';
}

// A hook command is scanned both as a script snippet and as part of its JSON
// file; keep one finding per rule and place, at the higher severity.
function sortFindings(findings) {
  const best = new Map();
  for (const f of findings) {
    const key = `${f.rule}\0${f.file}\0${f.line}`;
    const prev = best.get(key);
    if (!prev || severityRank(f.severity) > severityRank(prev.severity)) best.set(key, f);
  }
  return [...best.values()].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || String(a.file).localeCompare(String(b.file)) || a.line - b.line);
}

const MAX_EXTERNAL_PLUGINS = 25;

// Turns a marketplace source that is not a local path into a git remote and
// an optional path inside it.
function externalRemote(raw) {
  if (typeof raw === 'string') return { url: raw, ref: undefined, subdir: '' };
  if (!raw || typeof raw !== 'object') return null;
  const ref = raw.sha || raw.ref || undefined;
  if (raw.source === 'github' && raw.repo) return { url: raw.repo, ref, subdir: raw.path || '' };
  if ((raw.source === 'url' || raw.source === 'git') && raw.url) return { url: raw.url, ref, subdir: raw.path || '' };
  if (raw.source === 'git-subdir' && raw.url) return { url: raw.url, ref, subdir: raw.path || '' };
  return null;
}

// Clones each external plugin a marketplace lists (one clone per remote and
// ref) and scans it as a repository of its own, without following further.
async function scanExternal(external, opts) {
  const parts = [];
  const notScanned = [];
  const groups = new Map();
  external.forEach((p, i) => {
    if (i >= MAX_EXTERNAL_PLUGINS) {
      notScanned.push(`plugin "${p.name}" from ${p.source} (more than ${MAX_EXTERNAL_PLUGINS} external plugins)`);
      return;
    }
    const remote = externalRemote(p.raw);
    if (!remote) {
      notScanned.push(`plugin "${p.name}" from ${p.source} (source type not supported)`);
      return;
    }
    const key = `${remote.url}\0${remote.ref || ''}`;
    if (!groups.has(key)) groups.set(key, { remote, plugins: [] });
    groups.get(key).plugins.push({ ...p, subdir: remote.subdir });
  });

  for (const { remote, plugins } of groups.values()) {
    let fetched;
    try {
      fetched = acquire(remote.url, { ref: remote.ref });
    } catch (err) {
      for (const p of plugins) notScanned.push(`plugin "${p.name}" from ${p.source} (${err.message})`);
      continue;
    }
    try {
      for (const p of plugins) {
        const dir = path.resolve(fetched.dir, p.subdir || '.');
        if (!insideRepo(fetched.dir, dir) || !fs.existsSync(dir)) {
          notScanned.push(`plugin "${p.name}" from ${p.source} (path ${p.subdir} not found)`);
          continue;
        }
        const result = await scanRepo(dir, { ...opts, follow: false });
        parts.push({ name: p.name, source: { ...fetched.source, path: p.subdir || null }, result });
      }
    } finally {
      fetched.cleanup();
    }
  }
  return { parts, notScanned };
}

function verdict({ mode, findings, coverage, hardBlocks, autorun }) {
  const staticMax = findings.filter((f) => f.zone === 'loaded').reduce((acc, f) => maxSeverity(acc, f.severity), null);
  const staticHigh = staticMax && severityRank(staticMax) >= severityRank('HIGH');
  let risk = staticMax || 'LOW';
  if (!staticHigh && !coverage.complete) risk = 'UNKNOWN';
  const reasons = [...hardBlocks];
  let decision = decide(mode, risk, hardBlocks.length > 0);
  if (decision === 'ALLOW' && autorun && mode === 'strict') {
    decision = 'REVIEW';
    reasons.push(`${autorun} component(s) run automatically after install (strict mode)`);
  }
  if (!hardBlocks.length && decision !== 'ALLOW' && !reasons.length) reasons.push(`risk ${risk} in ${mode} mode`);
  return { risk, decision, reasons };
}

// Evaluates a repository that is not installed yet. Nothing in it runs:
// files are read as text and manifests are parsed as JSON.
async function scanRepo(dir, opts = {}) {
  const root = fs.realpathSync(dir);
  const ctx = new RepoContext(root);
  const stored = loadMode();
  let mode = opts.mode && MODES.includes(opts.mode) ? opts.mode : stored.mode;
  if (stored.error && !opts.mode) mode = 'strict';

  let digestInfo;
  try {
    digestInfo = treeDigest(root, REPO_LIMITS, { skipNames: SKIP_NAMES });
  } catch (err) {
    return {
      root, mode, decision: mode === 'strict' ? 'BLOCK' : 'REVIEW', risk: 'UNKNOWN',
      reasons: [`cannot read the repository: ${err.message}`], warnings: [], findings: [], external: [],
      components: { plugins: [], skills: [], commands: [], agents: [], hooks: [], mcp: [], settings: [] },
      coverage: { files_scanned: 0, skipped: [], complete: false, not_scanned: [] },
    };
  }

  const { plugins, marketplace } = findPlugins(ctx);
  const pluginDirSet = new Set(plugins.map((p) => p.dir));
  const hooks = [];
  const mcp = [];
  for (const p of plugins) {
    const auto = pluginAutorun(ctx, p);
    hooks.push(...auto.hooks);
    mcp.push(...auto.mcp);
  }
  const project = projectAutorun(ctx, pluginDirSet);
  hooks.push(...project.hooks);
  mcp.push(...project.mcp);
  const { skills, commands, agents } = findSkillsAndDocs(ctx);
  let invoked = collectInvoked(ctx, [...skills.map((s) => path.posix.join(s.rel === '.' ? '' : s.rel, 'SKILL.md')), ...commands], plugins);

  // Skills go through the full per-skill flow: identity, revocation, trust,
  // static scan and Jev.
  const { config } = loadConfig();
  const revocations = await loadRevocations(config, { fetchImpl: opts.fetchImpl, allowNetwork: opts.allowNetwork !== false });
  const skillResults = [];
  for (const s of skills) {
    const r = await evaluateSkill(s.dir, { name: s.name, mode, semantic: opts.semantic, revocations, record: false, fetchImpl: opts.fetchImpl, allowNetwork: opts.allowNetwork });
    skillResults.push({ ...r, rel: s.rel });
    for (const f of (r.static && r.static.findings) || []) {
      if (!f.accepted) ctx.add({ ...f, file: path.posix.join(s.rel === '.' ? '' : s.rel, f.file) });
    }
    if (r.semantic && r.semantic.status === 'ok') {
      for (const f of r.semantic.findings || []) ctx.add({ ...f, rule: 'jev', file: s.rel });
    }
  }

  // Every other file is scanned once, as text.
  const skillDirs = skills.map((s) => s.rel);
  const rest = digestInfo.entries.filter((e) => !underAny(e.path, skillDirs));
  const restScan = scanSkill(root, rest);
  for (const f of restScan.findings) ctx.add(f);

  const skillScanned = skillResults.reduce((n, r) => n + ((r.static && r.static.coverage.files_scanned) || 0), 0);
  const skillSkipped = skillResults.flatMap((r) => ((r.static && r.static.coverage.skipped) || []).map((s) => ({ ...s, path: path.posix.join(r.rel, s.path) })));
  const skipped = [...restScan.coverage.skipped, ...skillSkipped];
  let filesScanned = restScan.coverage.files_scanned + skillScanned;

  // Files a hook or MCP command names are loaded code wherever they live.
  const referenced = new Set([...hooks, ...invoked].flatMap((h) => h.scripts));
  for (const m of mcp) {
    for (const ref of scriptRefs(m.command || '')) referenced.add(path.posix.normalize(ref));
  }
  const zoneCtx = { skillDirs, pluginDirs: plugins.map((p) => p.rel), referenced };
  let findings = sortFindings(ctx.findings).map((f) => ({ ...f, zone: zoneOf(f.file, zoneCtx) }));
  for (const h of hooks) h.findings = findings.filter((f) => h.scripts.includes(f.file));
  // Inline commands in test fixtures or docs never run.
  invoked = invoked.filter((i) => zoneOf(i.file, zoneCtx) === 'loaded');

  let hardBlocks = skillResults
    .filter((r) => r.reasons.some((x) => /^(revoked|attestation rejected)/.test(x)))
    .map((r) => `skill ${r.skill}: ${r.reasons[0]}`);

  // Plugins the marketplace pulls from other repositories.
  const external = [];
  const componentPlugins = plugins.map(({ rel, name, version, via }) => ({ rel, name, version, via }));
  const componentSkills = skillResults.map((r) => ({ name: r.skill, rel: r.rel, decision: r.decision, risk: r.risk, tier: r.tier, digest: r.digest, identity: r.identity && r.identity.status }));
  const extList = (marketplace && marketplace.external) || [];
  if (extList.length && opts.follow === false) {
    for (const p of extList) ctx.incomplete.push(`plugin "${p.name}" from ${p.source} (external sources not followed)`);
  } else if (extList.length) {
    const { parts, notScanned } = await scanExternal(extList, opts);
    ctx.incomplete.push(...notScanned);
    for (const { name, source, result } of parts) {
      const prefix = `external/${name}`;
      const fix = (rel) => `${prefix}/${rel === '.' ? '' : rel}`.replace(/\/$/, '');
      external.push({ name, source, digest: result.digest, decision: result.decision, risk: result.risk });
      findings.push(...result.findings.map((f) => ({ ...f, file: fix(f.file) })));
      const c = result.components;
      componentPlugins.push(...(c.plugins.length ? c.plugins : [{ rel: '.', name, version: null }]).map((p) => ({ ...p, rel: fix(p.rel), via: 'external' })));
      componentSkills.push(...c.skills.map((s) => ({ ...s, rel: fix(s.rel) })));
      commands.push(...c.commands.map(fix));
      invoked.push(...(c.invoked || []).map((i) => ({ ...i, file: fix(i.file), scripts: i.scripts.map(fix) })));
      agents.push(...c.agents.map(fix));
      hooks.push(...c.hooks.map((h) => ({ ...h, file: fix(h.file), scripts: h.scripts.map(fix), findings: (h.findings || []).map((f) => ({ ...f, file: fix(f.file) })) })));
      mcp.push(...c.mcp.map((m) => ({ ...m, file: fix(m.file) })));
      filesScanned += result.coverage.files_scanned;
      skipped.push(...result.coverage.skipped.map((s) => ({ ...s, path: fix(s.path) })));
      ctx.incomplete.push(...result.coverage.not_scanned.map((n) => `${name}: ${n}`));
      ctx.warnings.push(...result.warnings.map((w) => `${name}: ${w}`));
      hardBlocks = hardBlocks.concat(result.reasons.filter((r) => /^skill .*: (revoked|attestation rejected)/.test(r)).map((r) => `${name}: ${r}`));
    }
    findings = sortFindings(findings);
  }

  // Only unread files that Claude Code would load make the result partial.
  const unreadLoaded = skipped.filter((s) => s.reason !== 'binary data' && (s.path.startsWith('external/') || zoneOf(s.path, zoneCtx) === 'loaded'));
  const coverage = {
    files_scanned: filesScanned,
    skipped,
    not_scanned: ctx.incomplete,
    complete: unreadLoaded.length === 0 && ctx.incomplete.length === 0,
  };
  const { risk, decision, reasons } = verdict({ mode, findings, coverage, hardBlocks, autorun: hooks.length + mcp.length });

  return {
    root,
    digest: digestInfo.digest,
    mode,
    decision,
    risk,
    reasons,
    warnings: ctx.warnings,
    marketplace: marketplace && { name: marketplace.name, plugins: marketplace.plugins, external: extList.map(({ name, source }) => ({ name, source })) },
    external,
    components: {
      plugins: componentPlugins,
      skills: componentSkills,
      commands,
      agents,
      hooks,
      mcp,
      settings: project.settings,
      invoked,
    },
    findings,
    coverage,
  };
}

// Fetches the target (URL, owner/repo or local path), scans it and removes
// any clone it made.
async function scanTarget(target, opts = {}) {
  const fetched = acquire(target, { ref: opts.ref });
  try {
    const result = await scanRepo(fetched.dir, opts);
    return { source: fetched.source, ...result, root: fetched.source.type === 'local' ? result.root : null };
  } finally {
    fetched.cleanup();
  }
}

module.exports = { scanRepo, scanTarget, isPinned, externalRemote };
