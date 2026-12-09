# agentbastion

Agent guard for Claude Code: scan a plugin or skill repository before installing it, and check skills when they load. Node.js 20 or later, no dependencies.

## Commands

- Tests: `npm test` (runs `node --test test/*.test.js`).
- CLI: `node bin/agentbastion.js <command>`; `node bin/agentbastion.js --help` lists commands.
- Validate the plugin manifest: `claude plugin validate .`

## Commit rules

These apply to every commit, whoever or whatever writes it. `scripts/git-hooks/commit-msg` enforces them; `npm install` turns the hook on (`git config core.hooksPath scripts/git-hooks`).

- Subject follows Conventional Commits: `type(scope): summary`, with type one of `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`. At most 72 characters, imperative mood.
- No AI attribution anywhere in the message:
  - no `Co-Authored-By`, `Assisted-by` or similar trailers naming Claude, Anthropic, Copilot, Cursor or any other AI tool;
  - no "Generated with/by ..." lines and no 🤖;
  - no links to agent sessions or conversations (for example `claude.ai/code/...`) and no session ID trailers.
- Writing about Claude Code as the subject of the work is fine (`feat(scan): read Claude Code hook args`).
- Never bypass the hook with `--no-verify`. If it refuses a message, fix the message.
- Never commit secrets, `.env` files, private keys (`*.pem`) or personal data.
