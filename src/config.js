'use strict';

const { readJson, writeJsonAtomic } = require('./util');
const { homeFile } = require('./home');

const TIERS = ['T0', 'T1'];

const DEFAULTS = Object.freeze({
  // Signed publishers whose attestations grant T0 (first party) or T1
  // (verified third party): [{ id, tier, keys: [{ key_id, public_key }] }]
  publishers: [],
  revocation: { file: null, url: null, ttl_seconds: 3600, timeout_ms: 3000 },
  // "Jev": optional semantic assessment by an external provider command.
  // Off by default; nothing leaves the machine unless the user turns it on.
  semantic: { enabled: false, command: null, timeout_ms: 30000, max_excerpt_bytes: 20000 },
});

function configPath() {
  return homeFile('config.json');
}

function withDefaults(raw) {
  return {
    publishers: Array.isArray(raw.publishers) ? raw.publishers : [],
    revocation: { ...DEFAULTS.revocation, ...(raw.revocation || {}) },
    semantic: { ...DEFAULTS.semantic, ...(raw.semantic || {}) },
  };
}

// An unreadable config never grants trust: the caller gets the defaults (no
// publishers, Jev off) plus an error, and the engine then runs in strict mode.
function loadConfig() {
  try {
    const raw = readJson(configPath(), {});
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('config.json must hold a JSON object');
    }
    return { config: withDefaults(raw), error: null };
  } catch (err) {
    return { config: withDefaults({}), error: `config.json unreadable: ${err.message}` };
  }
}

function saveConfig(config) {
  writeJsonAtomic(configPath(), config);
}

function addPublisher({ id, tier, keyId, publicKeyPem }) {
  if (!id || !keyId || !publicKeyPem) throw new Error('publisher id, key id and public key are required');
  if (!TIERS.includes(tier)) throw new Error(`tier must be one of ${TIERS.join(', ')}`);
  const { config, error } = loadConfig();
  if (error) throw new Error(error);
  let pub = config.publishers.find((p) => p.id === id);
  if (pub && pub.tier !== tier) throw new Error(`publisher ${id} already exists with tier ${pub.tier}`);
  if (!pub) {
    pub = { id, tier, keys: [] };
    config.publishers.push(pub);
  }
  pub.keys = (pub.keys || []).filter((k) => k.key_id !== keyId);
  pub.keys.push({ key_id: keyId, public_key: publicKeyPem });
  saveConfig(config);
  return pub;
}

function removePublisher(id) {
  const { config, error } = loadConfig();
  if (error) throw new Error(error);
  const before = config.publishers.length;
  config.publishers = config.publishers.filter((p) => p.id !== id);
  saveConfig(config);
  return before !== config.publishers.length;
}

module.exports = { loadConfig, saveConfig, addPublisher, removePublisher, configPath, TIERS };
