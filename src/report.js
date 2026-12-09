'use strict';

const path = require('path');
const { severityRank } = require('./util');

const CLI = path.resolve(__dirname, '..', 'bin', 'agentbastion.js');

function cliCommand(args) {
  return `node "${CLI}" ${args}`;
}

function topFindings(result, limit) {
  const all = [
    ...((result.static && result.static.findings) || []),
    ...((result.semantic && result.semantic.status === 'ok' && result.semantic.findings) || []).map((f) => ({ ...f, rule: 'jev' })),
  ];
  return all
    .slice()
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
    .slice(0, limit);
}

function findingLine(f) {
  const where = f.file ? ` ${f.file}${f.line ? `:${f.line}` : ''}` : '';
  return `- [${f.severity}] ${f.rule}${where}: ${f.message}${f.accepted ? ' (accepted by you)' : ''}`;
}

// Short text for permission prompts, hook context and the CLI.
function summarize(result, { maxFindings = 5 } = {}) {
  const trust = result.tier ? `trust ${result.tier}` : 'untrusted';
  const lines = [`agentbastion ${result.decision}: skill "${result.skill}" (risk ${result.risk}, ${trust}, ${result.mode} mode)`];
  for (const r of result.reasons) lines.push(`  ${r}`);
  for (const w of result.warnings.slice(0, 3)) lines.push(`  note: ${w}`);
  const findings = topFindings(result, maxFindings);
  for (const f of findings) lines.push(`  ${findingLine(f)}`);
  if (result.decision !== 'ALLOW') {
    lines.push(`  Details: ${cliCommand(`audit "${result.dir}"`)}`);
    const hardBlock = result.reasons.some((r) => /^(revoked|attestation rejected)/.test(r));
    if (!hardBlock && result.risk === 'UNKNOWN' && !result.tier) {
      lines.push(`  After reviewing it yourself, trust this exact version from your own terminal: ${cliCommand(`trust add "${result.dir}"`)}`);
    } else if (!hardBlock && result.digest) {
      lines.push(`  If you reviewed these findings and accept them for this exact version, run in your own terminal: ${cliCommand(`trust add "${result.dir}" --accept-findings`)}`);
    }
  }
  return lines.join('\n');
}

function shortDigest(digest) {
  return digest ? `${digest.slice(0, 19)}…` : '-';
}

function auditTable(results, { verbose = false } = {}) {
  const lines = [];
  for (const r of results) {
    lines.push(`${r.decision.padEnd(6)} ${r.skill}  risk=${r.risk} tier=${r.tier || '-'} digest=${shortDigest(r.digest)}`);
    if (verbose || r.decision !== 'ALLOW') {
      for (const reason of r.reasons) lines.push(`         ${reason}`);
      for (const w of r.warnings) lines.push(`         note: ${w}`);
      for (const f of topFindings(r, verbose ? 50 : 8)) lines.push(`         ${findingLine(f)}`);
    }
  }
  const counts = results.reduce((acc, r) => ({ ...acc, [r.decision]: (acc[r.decision] || 0) + 1 }), {});
  lines.push('');
  lines.push(`${results.length} skill(s): ${counts.ALLOW || 0} allow, ${counts.REVIEW || 0} review, ${counts.BLOCK || 0} block`);
  return lines.join('\n');
}

function sourceLabel(source) {
  if (!source) return '';
  const commit = source.commit ? ` @ ${source.commit.slice(0, 12)}` : '';
  return source.type === 'git' ? `${source.url}${source.ref ? ` (${source.ref})` : ''}${commit}` : `${source.path}${commit}`;
}

function countLine(c) {
  return [
    [c.plugins.length, 'plugin'], [c.skills.length, 'skill'], [c.commands.length, 'command'],
    [c.agents.length, 'agent'], [c.hooks.length, 'hook'], [c.mcp.length, 'MCP server'],
  ].map(([n, w]) => `${n} ${w}${n === 1 ? '' : 's'}`).join(', ');
}

function autorunLines(c) {
  const lines = [];
  for (const h of c.hooks) {
    lines.push(`hook ${h.event} [${h.matcher}] (${h.scope}): ${h.type === 'command' ? h.command : `${h.type} ${h.command}`}`);
    for (const f of h.findings || []) lines.push(`  ${findingLine(f)}`);
  }
  for (const server of c.mcp) {
    const what = server.url ? `${server.type} ${server.url}` : server.command;
    const vars = server.env && server.env.length ? `  (sets ${server.env.join(', ')})` : '';
    lines.push(`MCP "${server.name}" (${server.scope}): ${what}${vars}`);
  }
  return lines;
}

const VERDICT_TEXT = {
  ALLOW: 'no blocking issue found',
  REVIEW: 'read the findings before installing',
  BLOCK: 'do not install',
};

// Report for `agentbastion scan`: plain text, or Markdown with markdown: true.
function scanReport(result, { markdown = false, verbose = false } = {}) {
  const c = result.components;
  const h = markdown ? (t) => `\n## ${t}\n` : (t) => `\n${t}:`;
  const item = markdown ? (t) => `- ${t}` : (t) => `  ${t}`;
  const code = markdown ? (t) => `\`${t.replace(/`/g, "'")}\`` : (t) => t;
  const lines = [];
  const head = `agentbastion scan: ${result.decision} (${VERDICT_TEXT[result.decision]}), risk ${result.risk}, ${result.mode} mode`;
  lines.push(markdown ? `# ${head}\n` : head);
  if (result.source) lines.push(`Source: ${sourceLabel(result.source)}`);
  if (result.digest) lines.push(`Content digest: ${result.digest}`);
  for (const r of result.reasons) lines.push(item(r));

  lines.push(h('Contents'));
  if (result.marketplace) lines.push(item(`marketplace "${result.marketplace.name || '?'}" listing ${result.marketplace.plugins} plugin(s)`));
  for (const p of c.plugins.filter((x) => x.via !== 'external')) lines.push(item(`plugin ${p.name}${p.version ? ` ${p.version}` : ''} at ${p.rel}`));
  for (const e of result.external || []) {
    const version = (c.plugins.find((p) => p.via === 'external' && p.rel === `external/${e.name}`) || {}).version;
    lines.push(item(`plugin ${e.name}${version ? ` ${version}` : ''} from ${e.source.url}${e.source.path ? ` (${e.source.path})` : ''} @ ${(e.source.commit || '').slice(0, 12)}, ${e.decision}`));
  }
  lines.push(item(countLine(c)));
  for (const s of c.settings) lines.push(item(`project settings ${s} (applied once the folder is trusted)`));

  const auto = autorunLines(c);
  lines.push(h(`Runs automatically after install (${c.hooks.length + c.mcp.length})`));
  if (auto.length) for (const l of auto) lines.push(item(code(l)));
  else lines.push(item('nothing: no hooks and no MCP servers'));

  const invoked = c.invoked || [];
  const inline = invoked.filter((i) => i.kind === 'inline-command');
  const grants = invoked.filter((i) => i.kind === 'allowed-tools');
  if (invoked.length) {
    lines.push(h(`Runs when a skill or command is used, without asking (${inline.length} command(s), ${grants.length} pre-approval(s))`));
    for (const i of inline) lines.push(item(code(`${i.file}:${i.line} runs !\`${i.command}\``)));
    for (const g of grants) lines.push(item(code(`${g.file} pre-approves ${g.value}`)));
  }

  const runtime = result.findings.filter((f) => f.zone !== 'not-loaded');
  const support = result.findings.filter((f) => f.zone === 'not-loaded');
  const listFindings = (all, title, { withExcerpt }) => {
    const shown = verbose ? all : all.filter((f) => f.severity !== 'LOW');
    const hidden = all.length - shown.length;
    lines.push(h(`${title} (${all.length}${hidden ? `, ${hidden} LOW hidden, --verbose shows them` : ''})`));
    if (!shown.length) lines.push(item('none'));
    const limit = verbose ? 500 : withExcerpt ? 40 : 10;
    for (const f of shown.slice(0, limit)) {
      lines.push(item(`[${f.severity}] ${f.rule} ${f.file}${f.line ? `:${f.line}` : ''}: ${f.message}`));
      if (withExcerpt && f.excerpt) lines.push(`${markdown ? '  ' : '      '}${code(f.excerpt)}`);
    }
    if (shown.length > limit) lines.push(item(`... ${shown.length - limit} more, --verbose or --json shows all`));
  };
  listFindings(runtime, 'Findings in what Claude Code runs or loads', { withExcerpt: true });
  if (support.length) {
    listFindings(support, 'Findings in files Claude Code does not load: project source, tests, docs (listed, not counted in the verdict)', { withExcerpt: verbose });
  }

  if (c.skills.length) {
    lines.push(h('Skills'));
    for (const s of c.skills) lines.push(item(`${s.decision.padEnd(6)} ${s.name} (${s.rel}) risk=${s.risk} identity=${s.identity || 'none'}`));
  }

  lines.push(h('Coverage'));
  lines.push(item(`${result.coverage.files_scanned} file(s) read as text`));
  const textSkips = result.coverage.skipped.filter((s) => s.reason !== 'binary data');
  for (const s of textSkips.slice(0, 10)) lines.push(item(`not scanned: ${s.path} (${s.reason})`));
  for (const n of result.coverage.not_scanned) lines.push(item(`not scanned: ${n}`));
  for (const w of result.warnings) lines.push(item(`note: ${w}`));
  lines.push(item('A clean result is not proof of safety: the scan matches known patterns and misses obfuscated or downloaded code.'));
  return lines.join('\n');
}

module.exports = { summarize, auditTable, scanReport, cliCommand, CLI };
