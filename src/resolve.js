'use strict';

const fs = require('fs');
const path = require('path');
const { readJson } = require('./util');
const { claudeDir } = require('./home');

const SAFE_NAME = /^[A-Za-z0-9._-]+$/;

function installedPlugins() {
  let registry;
  try {
    registry = readJson(path.join(claudeDir(), 'plugins', 'installed_plugins.json'), null);
  } catch {
    return [];
  }
  if (!registry || typeof registry.plugins !== 'object') return [];
  const out = [];
  const seen = new Set();
  for (const [key, installs] of Object.entries(registry.plugins)) {
    const name = key.split('@')[0];
    for (const install of Array.isArray(installs) ? installs : []) {
      if (!install || typeof install.installPath !== 'string' || seen.has(install.installPath)) continue;
      seen.add(install.installPath);
      out.push({ name, installPath: install.installPath });
    }
  }
  return out;
}

// Where Claude Code loads skills from: the project, the user directory and
// every installed plugin.
function skillRoots(cwd) {
  const roots = [];
  if (cwd) roots.push({ scope: 'project', dir: path.join(cwd, '.claude', 'skills') });
  roots.push({ scope: 'user', dir: path.join(claudeDir(), 'skills') });
  for (const p of installedPlugins()) {
    roots.push({ scope: 'plugin', plugin: p.name, dir: path.join(p.installPath, 'skills') });
  }
  return roots;
}

function skillAt(dir) {
  try {
    if (!fs.statSync(path.join(dir, 'SKILL.md')).isFile()) return null;
    return fs.realpathSync(dir);
  } catch {
    return null;
  }
}

// Skill tool names are "name" for project and user skills and
// "plugin:name" for plugin skills.
function resolveSkill(name, cwd) {
  if (typeof name !== 'string' || !name) return null;
  let plugin = null;
  let skill = name.trim().replace(/^\//, '');
  const colon = skill.indexOf(':');
  if (colon !== -1) {
    plugin = skill.slice(0, colon);
    skill = skill.slice(colon + 1);
  }
  if (!SAFE_NAME.test(skill) || (plugin !== null && !SAFE_NAME.test(plugin))) return null;

  const roots = skillRoots(cwd);
  const ordered = plugin
    ? roots.filter((r) => r.plugin === plugin)
    : [...roots.filter((r) => r.scope !== 'plugin'), ...roots.filter((r) => r.scope === 'plugin')];
  for (const root of ordered) {
    const candidate = path.join(root.dir, skill);
    const real = skillAt(candidate);
    if (real) return { name, dir: real, path: candidate, scope: root.scope, plugin: root.plugin || null };
  }
  return null;
}

function listInstalledSkills(cwd) {
  const out = [];
  const seen = new Set();
  for (const root of skillRoots(cwd)) {
    let names;
    try {
      names = fs.readdirSync(root.dir);
    } catch {
      continue;
    }
    for (const entry of names.sort()) {
      const candidate = path.join(root.dir, entry);
      const real = skillAt(candidate);
      if (!real || seen.has(real)) continue;
      seen.add(real);
      const name = root.scope === 'plugin' ? `${root.plugin}:${entry}` : entry;
      out.push({ name, dir: real, path: candidate, scope: root.scope, plugin: root.plugin || null });
    }
  }
  return out;
}

module.exports = { resolveSkill, listInstalledSkills, skillRoots };
