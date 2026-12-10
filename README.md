# agentbastion

Know what an agent plugin will run before you install it, and guard what it loads afterwards.

agentbastion is an agent guard for Claude Code. It does two jobs:

- **Before you install.** `agentbastion scan owner/repo` clones a plugin, skill or marketplace repository without running anything from it and reports what it would run: hooks, MCP servers, inline commands in skills, pre-approved tools, project settings and plugins it pulls from other repositories. See [Scan a repository before installing it](#scan-a-repository-before-installing-it).
- **After you install.** As a plugin, it checks every skill when Claude Code loads it, so a malicious or tampered skill cannot quietly run code on your machine.

Every skill goes through the same flow:

```
Install / load skill
  -> verify identity and content hash, check revocation
  -> trusted (T0 / T1 / T2)?
       yes -> auto trust: skip Jev (the static scan still runs)
       no  -> security engine: static scan + Jev, cached by digest
  -> local policy: ALLOW / REVIEW / BLOCK
```

A new version, an expired attestation or a revoked publisher invalidates earlier trust.

No dependencies: Node.js 20 or later only.

## Install

```bash
/plugin marketplace add KiOnCloud/agentbastion
/plugin install agentbastion@agentbastion
```

To scan a repository without installing the plugin, clone this repository and run `node bin/agentbastion.js scan owner/repo`.

Restart Claude Code. On the next session start agentbastion audits every installed skill (project `.claude/skills`, user `~/.claude/skills` and every installed plugin).

## Where it acts

| Moment | Hook | What happens |
|---|---|---|
| Session start | `SessionStart` | Audits all installed skills and tells Claude which are blocked or need review. |
| Claude calls a skill | `PreToolUse` on `Skill` | BLOCK denies the call, REVIEW asks you with the findings, ALLOW passes. |
| You type `/skill-name` | `UserPromptSubmit` | BLOCK stops the prompt. REVIEW tells Claude to show you the findings first. |
| A skill lands on disk | `PostToolUse` on `Bash`, `Write`, `Edit` | Re-checks new or changed skills right after the tool call and reports them. |
| Running a blocked skill's files | `PreToolUse` on `Bash` | Denied. Reading or removing them is allowed. |
| The agent edits agentbastion itself | `PreToolUse` on `Bash`, `Write`, `Edit` | Denied for `~/.agentbastion` and the plugin's own files. |

## Scan a repository before installing it

```bash
node bin/agentbastion.js scan anthropics/skills
node bin/agentbastion.js scan https://github.com/owner/plugin.git --ref v1.2.0 --markdown --out report.md
node bin/agentbastion.js scan ./already-cloned-repo --json
```

`scan` takes `owner/repo` (GitHub), an `https` or `ssh` remote, or a local directory. A remote is shallow-cloned into a temporary folder and removed afterwards. Nothing from the repository runs while it is fetched: git hooks, submodules, LFS filters and the `file` and `ext` transports are all off. A local directory is read in place and never changed.

The report covers:
- **What is in it.** Plugins (from `.claude-plugin/plugin.json` and every plugin a `marketplace.json` lists), skills, commands, agents, hooks, MCP servers and project settings.
- **What runs automatically after install.** Every hook with its event, matcher and command, and every MCP server with its command or URL. Hook commands are scanned as scripts, and so are the files they name.
- **What runs when a skill or command is used, without asking.** Inline `` !`command` `` lines in skills and slash commands (Claude Code runs them as the file loads) and every `allowed-tools` pre-approval. A pre-approval of `Bash` with no restriction is a MEDIUM finding.
- **Plugins from other repositories.** A marketplace that lists plugins hosted elsewhere (`github`, `url`, `git-subdir` sources) is followed one level, with one clone per remote. `--no-follow` turns this off, and those plugins are then reported as not scanned.
- **Findings, split by what Claude Code loads.** Plugin files, skill folders, `.claude/`, `.mcp.json`, `CLAUDE.md` files and files a hook or MCP command names count toward the verdict. Tests, fixtures, docs, examples, CI files and ordinary project source are listed separately and do not count, because nothing runs them on install.
- **Checks only a repository needs:**
  - MCP servers started with `npx`, `uvx` and similar runners without a pinned version;
  - remote MCP servers;
  - project settings that set `ANTHROPIC_BASE_URL`, `NODE_OPTIONS` or similar variables, turn on `bypassPermissions`, start every MCP server without asking, or run an `apiKeyHelper` command;
  - manifest paths that point outside the repository.
- **Every skill through the full flow:** identity, revocation, trust, the static scan and Jev.

The verdict uses the current policy mode, or the one given with `--mode`. In `strict` mode a repository with hooks or MCP servers needs review even when nothing was found. The exit status is `0` for ALLOW and `6` for REVIEW or BLOCK.

## Trust tiers

| Tier | Granted by | Notes |
|---|---|---|
| T0 | A valid attestation signed by a publisher you registered as first party | Revocation must be confirmed. A stale revocation list drops this tier. |
| T1 | A valid attestation signed by a verified third-party publisher | Same rules as T0. |
| T2 | You, for one exact content digest (`trust add`) | Ignored in strict mode. Any file change drops it. |

Trust skips Jev but never hides a static finding. The only way to set aside a finding is `trust add --accept-findings`. You run it yourself after reviewing, and it is bound to that exact digest.

A forged attestation (bad signature from a registered key) and anything revoked are blocked in every mode. Accepted findings never undo that.

## Policy modes

Default: `guarded`. Raising the mode applies at once. Lowering it needs you at an interactive terminal. An unreadable `policy.json` or `config.json` fails closed to `strict`.

| Risk | advisory | guarded | strict |
|---|---|---|---|
| LOW | ALLOW | ALLOW | ALLOW |
| UNKNOWN | ALLOW | ALLOW | REVIEW |
| MEDIUM | ALLOW | ALLOW | REVIEW |
| HIGH | ALLOW (warns) | REVIEW | BLOCK |
| CRITICAL | REVIEW | BLOCK | BLOCK |

How risk is set:
- A static HIGH or CRITICAL finding is never lowered by trust or by Jev.
- Without trust and without a Jev answer, a skill is `UNKNOWN`, never `LOW`.
- Jev can raise the risk. It only proves `LOW` when it and the static scan saw the whole package.

## Static scan

The static scan reads every file and never executes or follows links. Rules cover:
- download-and-run and reverse shells;
- encoded execution, including a payload decoded into a variable or file and run on a later line, destructive deletes and disabling OS protection;
- credential access and exfiltration hosts;
- persistence and agent config tampering;
- permission bypass and quarantine stripping;
- prompt injection;
- invisible Unicode (tag characters, bidi controls, zero-width);
- symlinks leaving the skill and compiled executables;
- dynamic eval, shell exec, unsafe deserialisation and encoded blobs.

Findings carry file and line. Prose that only quotes a pattern, and official installers (astral.sh, sdk.cloud.google.com and others), score lower than the same text in a script.

## Jev (semantic assessment)

Jev is off by default, and nothing leaves the machine unless you turn it on. To enable it, point it at any provider command in `~/.agentbastion/config.json`:

```json
{
  "semantic": { "enabled": true, "command": ["node", "/path/to/provider.js"], "timeout_ms": 30000 }
}
```

The provider receives on stdin `{ schema, skill, digest, static_findings, files: [{ path, class, excerpt }], complete }`. Excerpts are redacted for keys and tokens and capped by `max_excerpt_bytes`.

It answers on stdout with `{ "risk": "LOW|MEDIUM|HIGH|CRITICAL", "findings": [{ "severity", "message", "file" }], "complete": true }`.

A failed or malformed answer counts as no answer. Complete answers are cached for 30 days by digest, scanner revision and provider.

## Publishers and revocation

A publisher signs a skill:

```bash
agentbastion keygen --out ./keys
agentbastion sign ./my-skill --publisher acme --key-id acme-2026 --private-key ./keys/private.pem --version 1.2.0 --expires-days 90
```

This writes `skill.attestation.json`: an Ed25519 signature over the publisher, skill, version, content digest, key and validity window.

To trust a publisher, run this in your own terminal:

```bash
agentbastion publisher add acme --tier T1 --key-id acme-2026 --public-key ./acme-public.pem
```

Revocations live in `~/.agentbastion/revocations.json`: `publishers`, `keys`, `digests` and `releases` (`{ publisher, skill, versions }`). Add one with `agentbastion revoke publisher acme`.

You can also set `revocation.url` in `config.json` to a remote list in the same format. It is cached for `ttl_seconds`. While it cannot be refreshed, publisher trust (T0/T1) is not applied.

A revocation list can only take trust away. That is why it needs no signature.

## CLI

```bash
node bin/agentbastion.js scan owner/repo        # before installing, see "Scan a repository"
node bin/agentbastion.js audit --all
node bin/agentbastion.js audit ./some-skill --mode strict --verbose
node bin/agentbastion.js status
node bin/agentbastion.js policy strict
node bin/agentbastion.js trust add ./some-skill [--accept-findings]   # your own terminal only
```

Inside Claude Code, run `/agentbastion:audit` and `/agentbastion:status`.

Exit status:
- `0` ok;
- `2` usage;
- `3` needs confirmation at an interactive terminal;
- `5` target missing;
- `6` a skill needs review or is blocked.

State lives in `~/.agentbastion` (override with `AGENTBASTION_HOME`).

## Limits

- Claude Code shows every installed skill's name and description to the model at start-up. agentbastion cannot hide that text. It blocks using the skill and running its files, and tells Claude which skills not to use.
- An install is noticed after the files land on disk. Enforcement happens when the skill is used.
- Bash checks match paths and command words. They are not a sandbox.
- agentbastion does not stop someone from disabling the plugin in Claude Code settings. Protect those settings with Claude Code's own permission rules.
- The static rules are heuristics. Review what they flag, and use Jev or a stricter mode for more assurance.
- `scan` reads what the repository holds now. Code that a hook or MCP server downloads at run time, and packages it installs, are not in the report.
- Which files count as tests, docs or project source is decided by path. A hook script that imports a file from `test/` makes that import run without the scan knowing; only files a hook or MCP command names directly are counted as loaded.

## Tests

```bash
npm test
```

## Contributing

Run `npm install` once: it turns on the commit-msg hook in `scripts/git-hooks`. Commit subjects follow Conventional Commits, and commit messages carry no AI attribution. The full rules are in [CLAUDE.md](CLAUDE.md#commit-rules).
