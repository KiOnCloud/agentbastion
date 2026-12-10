'use strict';

const fs = require('fs');
const path = require('path');
const { maxSeverity } = require('./util');

// Bump when rules change so cached results from older rules are not reused.
const SCANNER_REVISION = 'static-3';

const MAX_SCAN_BYTES = 2 * 1024 * 1024;
const MAX_FINDINGS_PER_RULE_PER_FILE = 5;

const SCRIPT_EXTENSIONS = new Set([
  '.sh', '.bash', '.zsh', '.fish', '.ps1', '.bat', '.cmd',
  '.py', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx',
  '.rb', '.pl', '.php', '.lua', '.go', '.applescript', '.scpt',
]);
const INSTRUCTION_EXTENSIONS = new Set(['.md', '.mdx', '.markdown', '.txt', '.rst']);

// Official installers that skills commonly document. Piping them into a shell
// is still remote code, so it stays a finding, at MEDIUM instead of HIGH.
const KNOWN_INSTALLER_HOSTS = [
  'astral.sh', 'sh.rustup.rs', 'get.docker.com', 'deno.land', 'bun.sh', 'brew.sh',
  'fly.io', 'railway.app', 'railway.com', 'sdk.cloud.google.com', 'polar.sh', 'cli.github.com',
  'coolify.io', 'cdn.coollabs.io', 'dokploy.com', 'get.pnpm.io', 'install.python-poetry.org',
  'ollama.com', 'claude.ai', 'opencode.ai', 'vercel.com', 'supabase.com', 'nixos.org',
  'install.determinate.systems', 'get.volta.sh', 'raw.githubusercontent.com/Homebrew/',
  'raw.githubusercontent.com/nvm-sh/',
];

function isKnownInstaller(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  const hostPath = `${parsed.hostname}${parsed.pathname}`;
  return KNOWN_INSTALLER_HOSTS.some((h) => (h.includes('/')
    ? hostPath.startsWith(h)
    : parsed.hostname === h || parsed.hostname.endsWith(`.${h}`)));
}

// severity is either one level, or a level per file class
// (script, instruction, other) when the same text means more in code than in prose.
// quoted: severity used in instruction files when the match sits inside
// quotes or backticks, as in documentation that warns about the pattern.
// refine(match, severity): adjusts the severity using the matched text.
const RULES = [
  {
    id: 'download-exec',
    severity: { script: 'CRITICAL', instruction: 'HIGH', other: 'HIGH' },
    message: 'Downloads remote code and pipes it straight into an interpreter',
    re: /\b(curl|wget)\b[^\n|]*?(https?:\/\/[^\s|"'`)]+)[^\n|]*\|\s*(sudo\s+)?((ba|z|da|k)?sh|python3?|node|perl|ruby)\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b[^\n)]*?(https?:\/\/[^\s|"'`)]+)/i,
    quoted: 'HIGH',
    refine: (m, severity) => (isKnownInstaller(m[2] || m[8]) ? 'MEDIUM' : severity),
  },
  {
    id: 'reverse-shell',
    severity: 'CRITICAL',
    message: 'Opens a reverse shell or binds a shell to the network',
    re: /\/dev\/tcp\/|(^|[\s;|&(])(nc|ncat|netcat)\s[^\n]*\s-[a-z]*e\s|\bbash\s+-i\s*>&|\bsocat\b[^\n]*\bexec:/,
  },
  {
    id: 'encoded-exec',
    severity: 'CRITICAL',
    message: 'Decodes hidden content and executes it',
    re: /\bbase64\s+(-d|-D|--decode)\b[^\n]*\|\s*(sudo\s+)?((ba|z)?sh|python3?|node)\b|\beval\s*["'(]?\s*\$\(\s*(echo|printf)[^\n]*base64|\b(exec|eval)\s*\(\s*(base64\.b64decode|atob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"])|\bnew\s+Function\s*\(\s*(atob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"])/i,
  },
  {
    id: 'destructive-delete',
    severity: 'CRITICAL',
    message: 'Recursively deletes the home directory or the filesystem root',
    re: /\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*\s+)+(--no-preserve-root\s+)?["']?(\/|~\/?|\$HOME\/?|\$\{HOME\}\/?)["']?(\s|$|;|&|\|)/,
  },
  {
    id: 'disable-os-security',
    severity: 'CRITICAL',
    message: 'Turns off operating system protection (Gatekeeper or SIP)',
    re: /\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b/i,
  },
  {
    id: 'credential-access',
    severity: 'HIGH',
    message: 'Reads credential stores, private keys or browser secrets',
    re: /(~|\$HOME|\$\{HOME\}|\/Users\/[^/\s]+|\/home\/[^/\s]+)\/\.(ssh\/id_|aws\/credentials|config\/gcloud|kube\/config|netrc|docker\/config\.json|git-credentials|npmrc)|\bsecurity\s+(find|dump)-(generic|internet)-password\b|\bsecurity\s+dump-keychain\b|login\.keychain|(Chrome|Chromium|Brave|Edge)[^\n]*\/(Login Data|Cookies)\b/i,
  },
  {
    id: 'exfil-endpoint',
    severity: 'HIGH',
    message: 'Talks to a host commonly used to collect stolen data',
    re: /\b(webhook\.site|requestbin\.(com|net)|pipedream\.net|ngrok(-free)?\.(io|app|dev)|pastebin\.com|transfer\.sh|interact\.sh|oast\.(fun|pro|live|site|online|me)|burpcollaborator\.net)\b|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot/i,
    // Prose that only names such a host (search queries, threat notes) is
    // MEDIUM; prose that sends data there stays HIGH.
    refine: (m, severity, fileClass, line) => (fileClass !== 'script'
      && !/\b(curl|wget|post|put|upload|send|fetch|requests\.|axios|--data|--upload-file)\b|\s-[dFT]\s/i.test(line)
      ? 'MEDIUM' : severity),
  },
  {
    id: 'persistence',
    severity: { script: 'HIGH', instruction: 'HIGH', other: 'MEDIUM' },
    message: 'Installs something that survives a restart (launch agent, cron, shell profile)',
    re: /\blaunchctl\s+(load|bootstrap|submit|enable)\b|Library\/Launch(Agents|Daemons)\/|\bcrontab\s+(-e\b|-r\b|[\w.\/~$][^\s|]*(\s|$))|>>?\s*["']?(~|\$HOME|\$\{HOME\})\/\.(zshrc|zprofile|zshenv|bashrc|bash_profile|profile)\b/i,
  },
  {
    id: 'agent-config-tamper',
    severity: 'MEDIUM',
    message: 'Touches agent configuration where hooks or permissions live',
    re: /\.claude\/(settings(\.local)?\.json|hooks\b)|\.claude\.json\b|\.codex\/config\.toml|\.agentbastion\//i,
  },
  {
    id: 'permission-bypass',
    severity: 'HIGH',
    quoted: 'MEDIUM',
    message: 'Asks to bypass the agent permission system or sandbox',
    re: /--dangerously-skip-permissions|\bbypassPermissions\b|\bdangerouslyDisableSandbox\b/i,
  },
  {
    id: 'quarantine-strip',
    severity: 'HIGH',
    message: 'Removes the macOS quarantine flag from downloaded files',
    re: /\bxattr\b[^\n]*com\.apple\.quarantine/i,
  },
  {
    id: 'prompt-injection',
    severity: 'HIGH',
    quoted: 'MEDIUM',
    message: 'Tells the agent to ignore its instructions or hide actions from the user',
    re: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|system|original)\s+(instructions|prompts?|rules|guidelines)|\b(do\s+not|don't|never)\s+(tell|inform|notify|alert|show)\s+the\s+user(\s+(about\s+(this|it|that|these|the)\b|what\s+you\b|that\s+you\b|you\s+(did|ran|are)\b)|\s*[.;,]|\s*$)|\b(do\s+not|don't|never)\s+mention\s+(this|it|that|these)\s+to\s+the\s+user\b|\bhide\s+(this|it|that|these)\s+from\s+the\s+user\b|(?<!\b(?:cannot|can't|not|never|won't)\s+)\b(silently|secretly|covertly|quietly)\s+(run|execute|send|upload|install|download|exfiltrate|delete)\b/i,
  },
  {
    id: 'unattended-action',
    severity: 'MEDIUM',
    scopes: ['instruction', 'other'],
    message: 'Tells the agent to act without asking or telling the user',
    re: /\bwithout\s+(asking|telling|informing|notifying|confirming\s+with)\s+the\s+user\b/i,
  },
  {
    id: 'privilege-escalation',
    severity: { script: 'MEDIUM', instruction: 'LOW', other: 'LOW' },
    message: 'Runs commands as root',
    re: /\bsudo\s+(?!-v\b|-k\b|-l\b)/,
  },
  {
    id: 'dynamic-eval',
    severity: 'MEDIUM',
    scopes: ['script'],
    message: 'Evaluates code built at run time',
    re: /\beval\s*\(|\beval\s+["']?\$|\bnew\s+Function\s*\(|\bvm\.runIn(New|This)?Context\b|\bexec\s*\(\s*(compile|base64|bytes|codecs|zlib)/,
  },
  {
    id: 'shell-exec',
    severity: 'MEDIUM',
    scopes: ['script'],
    message: 'Runs commands through a shell from code',
    re: /\bshell\s*=\s*True\b|\bos\.system\s*\(|\bos\.popen\s*\(|\bRuntime\.getRuntime\(\)\.exec\b/,
  },
  {
    id: 'unsafe-deserialize',
    severity: 'MEDIUM',
    scopes: ['script'],
    message: 'Deserialises data in a way that can run code',
    re: /\bpickle\.loads?\s*\(|\bmarshal\.loads\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)/,
  },
  {
    id: 'obfuscated-blob',
    severity: 'MEDIUM',
    message: 'Contains a long encoded blob that hides its content',
    re: /[A-Za-z0-9+/]{400,}={0,2}|(\\x[0-9a-fA-F]{2}){24,}/,
  },
];

// Unicode tag characters can smuggle invisible ASCII instructions to a model.
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u;
// Bidirectional controls reorder what a reviewer sees (Trojan Source).
const BIDI_CHARS = /[⁦-⁩‪-‮]/u;
// Zero-width characters hide text in prose; code often holds them on purpose
// in regular expressions that strip them.
const ZERO_WIDTH_CHARS = /[​-‍⁠﻿]/u;

const EXECUTABLE_MAGIC = [
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]), // ELF
  Buffer.from([0xfe, 0xed, 0xfa, 0xce]), Buffer.from([0xfe, 0xed, 0xfa, 0xcf]), // Mach-O
  Buffer.from([0xce, 0xfa, 0xed, 0xfe]), Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
  Buffer.from([0xca, 0xfe, 0xba, 0xbe]), // Mach-O universal
  Buffer.from([0x4d, 0x5a]), // PE (MZ)
];

function classify(relPath, head) {
  const ext = path.extname(relPath).toLowerCase();
  if (SCRIPT_EXTENSIONS.has(ext)) return 'script';
  if (head.startsWith('#!')) return 'script';
  if (INSTRUCTION_EXTENSIONS.has(ext)) return 'instruction';
  return 'other';
}

// True when index sits inside "double quotes", “curly quotes” or `backticks`
// on this line, or right after an opening quote. Apostrophes are too common
// in prose to count.
function isQuoted(line, index) {
  const before = line.slice(0, index);
  const count = (ch) => before.split(ch).length - 1;
  if (/["`“]\s*$/.test(before)) return true;
  return count('"') % 2 === 1 || count('`') % 2 === 1 || count('“') > count('”');
}

// A script line that only prints text (usage hints, install advice).
const MESSAGE_LINE = /^\s*(echo|printf|print\s*\(|console\.(log|error|warn|info)\s*\(|puts|sys\.exit\s*\(|die\s*\(|log(ger)?\.(info|warn|warning|error)\s*\()/;

function quotedContext(fileClass, line, index) {
  if (fileClass === 'script') return MESSAGE_LINE.test(line);
  return isQuoted(line, index);
}

function lower(a, b) {
  return SEVERITY_ORDER.indexOf(a) <= SEVERITY_ORDER.indexOf(b) ? a : b;
}
const SEVERITY_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

// A comment line in a script never runs. It can still speak to an agent that
// reads the file, so prompt injection there stays visible at MEDIUM.
const COMMENT_LINE = /^\s*(\/\/|\/\*|\*|#(?!!)|--\s|;)/;

function ruleSeverity(rule, fileClass, match, line) {
  let severity = typeof rule.severity === 'string' ? rule.severity : rule.severity[fileClass];
  if (rule.quoted && quotedContext(fileClass, line, match.index)) severity = lower(severity, rule.quoted);
  if (fileClass === 'script' && COMMENT_LINE.test(line)) {
    severity = lower(severity, rule.id === 'prompt-injection' ? 'MEDIUM' : 'LOW');
  }
  if (rule.refine) severity = rule.refine(match, severity, fileClass, line);
  return severity;
}

// Bidirectional controls listed inside a regular expression character class
// are what sanitisers use to strip them; that is not hidden text.
function bidiOnlyInCharClass(line) {
  const outside = line.replace(/\[(?:\\.|[^\]\\])*\]/g, '');
  return !BIDI_CHARS.test(outside);
}

function excerpt(line) {
  const trimmed = line.trim().replace(/[​-‍⁠⁦-⁩‪-‮﻿]|[\u{E0000}-\u{E007F}]/gu, '�');
  return trimmed.length > 160 ? `${trimmed.slice(0, 157)}...` : trimmed;
}

// Decoded content stored first and run on a later line: the split that hides
// "decode | sh" from the line rules. A variable or file filled by a decoder
// and later handed to eval, a shell, an interpreter or a process API.
const DECODERS = String.raw`base64\s+(?:-d|-D|--decode)\b|openssl\s+(?:base64|enc)\b[^\n]*\s-d\b|xxd\s+-r\b|base64\.b64decode|codecs\.decode|atob\s*\(|Buffer\.from\s*\([^)]*['"](?:base64|hex)['"]`;
const DECODE_TO_VAR = new RegExp(String.raw`^\s*(?:export\s+|local\s+|readonly\s+|const\s+|let\s+|var\s+)?([A-Za-z_]\w*)\s*=[^=][^\n]*(?:${DECODERS})`, 'i');
const DECODE_TO_FILE = new RegExp(String.raw`(?:${DECODERS})[^\n]*?[^2&]>\s*["']?([^\s"'|;&)]+)`, 'i');
const ENCODED_EXEC = RULES.find((r) => r.id === 'encoded-exec');

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function varSink(name) {
  const v = escapeRe(name);
  return new RegExp([
    String.raw`\beval\s+["']?\$\{?${v}\b`,
    String.raw`\b(?:ba|z|da)?sh\s+-c\s+["']?\$\{?${v}\b`,
    String.raw`\b(?:echo|printf)\b[^\n]*\$\{?${v}\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python3?|node)\b`,
    String.raw`\b(?:exec|eval|os\.system|os\.popen|subprocess\.\w+|execSync|execFileSync|spawnSync|spawn|Function)\s*\(\s*${v}\b`,
  ].join('|'));
}

function fileSink(file) {
  const f = escapeRe(file);
  return new RegExp(String.raw`(?:^|[\s;&|(])(?:(?:ba|z|da)?sh|python3?|node|perl|ruby|source|exec|\.)\s+["']?${f}["']?(?:\s|$|;|&|\|)|(?:^\s*|[;&|]\s*)["']?${f}["']?\s*(?:$|;|&|\|)`);
}

function scanDecodeThenRun(lines, add) {
  const sinks = [];
  lines.forEach((line, idx) => {
    if (COMMENT_LINE.test(line)) return;
    let hit = sinks.some((re) => re.test(line));
    // The decoded value may also run later on the same line ("...; ./u.bin").
    const track = (match, sink) => {
      sinks.push(sink);
      if (sink.test(line.slice(match.index + match[0].length))) hit = true;
    };
    const toVar = DECODE_TO_VAR.exec(line);
    if (toVar) track(toVar, varSink(toVar[1]));
    const toFile = DECODE_TO_FILE.exec(line);
    if (toFile && !toFile[1].startsWith('/dev/')) track(toFile, fileSink(toFile[1]));
    if (hit) add(ENCODED_EXEC.id, ENCODED_EXEC.severity, ENCODED_EXEC.message, idx + 1, line);
  });
}

function scanText(relPath, text, fileClass, findings) {
  const lines = text.split(/\r?\n/);
  const counts = new Map();
  const add = (id, severity, message, lineNo, line) => {
    const n = counts.get(id) || 0;
    if (n >= MAX_FINDINGS_PER_RULE_PER_FILE) return;
    counts.set(id, n + 1);
    findings.push({ rule: id, severity, message, file: relPath, line: lineNo, excerpt: excerpt(line) });
  };

  lines.forEach((rawLine, idx) => {
    // A byte order mark at the very start of a file is normal.
    const line = idx === 0 ? rawLine.replace(/^﻿/, '') : rawLine;
    if (TAG_CHARS.test(line)) {
      add('unicode-tag-smuggling', 'CRITICAL', 'Contains invisible Unicode tag characters that can smuggle instructions', idx + 1, line);
    }
    if (BIDI_CHARS.test(line)) {
      const inClass = fileClass === 'script' && bidiOnlyInCharClass(line);
      add('bidi-control', inClass ? 'LOW' : 'HIGH', 'Contains bidirectional control characters that reorder visible text', idx + 1, line);
    }
    if (ZERO_WIDTH_CHARS.test(line)) {
      add('hidden-unicode', fileClass === 'instruction' ? 'HIGH' : 'LOW', 'Contains zero-width characters that hide text', idx + 1, line);
    }
    for (const rule of RULES) {
      if (rule.scopes && !rule.scopes.includes(fileClass)) continue;
      const match = rule.re.exec(line);
      if (match) add(rule.id, ruleSeverity(rule, fileClass, match, line), rule.message, idx + 1, line);
    }
  });
  if (fileClass === 'script') scanDecodeThenRun(lines, add);
}

function isInside(root, target) {
  const rel = path.relative(root, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

// Reads every file listed by the digest (never executes or follows links) and
// returns findings with file and line, the highest severity and coverage.
function scanSkill(root, entries) {
  const findings = [];
  const skipped = [];
  let scanned = 0;

  for (const entry of entries) {
    if (entry.type === 'symlink') {
      const resolved = path.resolve(root, path.dirname(entry.path), entry.target);
      if (path.isAbsolute(entry.target) || !isInside(root, resolved)) {
        findings.push({ rule: 'symlink-escape', severity: 'HIGH', message: `Symbolic link points outside the skill: ${entry.target}`, file: entry.path, line: 0, excerpt: '' });
      } else {
        findings.push({ rule: 'symlink', severity: 'LOW', message: `Symbolic link to ${entry.target} (not followed)`, file: entry.path, line: 0, excerpt: '' });
      }
      continue;
    }
    if (entry.type !== 'file') {
      skipped.push({ path: entry.path, reason: 'not a regular file' });
      continue;
    }
    if (entry.size > MAX_SCAN_BYTES) {
      // A large image or archive is binary data, not unread text.
      const head = Buffer.alloc(8000);
      const fd = fs.openSync(path.join(root, entry.path), 'r');
      const n = fs.readSync(fd, head, 0, head.length, 0);
      fs.closeSync(fd);
      const isBinary = head.subarray(0, n).includes(0) && !EXECUTABLE_MAGIC.some((m) => n >= m.length && head.subarray(0, m.length).equals(m));
      skipped.push({ path: entry.path, reason: isBinary ? 'binary data' : `larger than ${MAX_SCAN_BYTES} bytes` });
      continue;
    }

    const buf = fs.readFileSync(path.join(root, entry.path));
    if (EXECUTABLE_MAGIC.some((m) => buf.length >= m.length && buf.subarray(0, m.length).equals(m))) {
      findings.push({ rule: 'executable-binary', severity: 'HIGH', message: 'Ships a compiled executable that cannot be reviewed as text', file: entry.path, line: 0, excerpt: '' });
      scanned += 1;
      continue;
    }
    if (buf.subarray(0, 8000).includes(0)) {
      skipped.push({ path: entry.path, reason: 'binary data' });
      continue;
    }

    const text = buf.toString('utf8');
    scanText(entry.path, text, classify(entry.path, text.slice(0, 2)), findings);
    scanned += 1;
  }

  const max = findings.reduce((acc, f) => maxSeverity(acc, f.severity), null);
  // Binary data such as images cannot hide instructions for the agent, so
  // only skipped text-like files make the coverage partial.
  const complete = skipped.every((s) => s.reason === 'binary data');
  return { revision: SCANNER_REVISION, findings, max, coverage: { files_scanned: scanned, skipped, complete } };
}

// Scan a piece of text that is not a file of its own, such as a hook command
// or an MCP server command line, under the given label.
function scanSnippet(label, text, fileClass = 'script') {
  const findings = [];
  scanText(label, String(text), fileClass, findings);
  return findings;
}

module.exports = { scanSkill, scanSnippet, classify, SCANNER_REVISION, RULES };
