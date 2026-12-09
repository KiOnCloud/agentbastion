---
description: Audit installed skills (or the given skill directories) with agentbastion
argument-hint: "[skill-dir ...]"
allowed-tools: Bash(node:*)
---

Run the agentbastion audit and report the result to the user.

- With no arguments, run: `node "${CLAUDE_PLUGIN_ROOT}/bin/agentbastion.js" audit --all`
- With arguments ($ARGUMENTS), run: `node "${CLAUDE_PLUGIN_ROOT}/bin/agentbastion.js" audit $ARGUMENTS`

Exit status 6 means at least one skill needs review or is blocked; that is a result, not a failure.

Report every skill marked BLOCK or REVIEW with its risk, its main findings (file and line) and what the user can do. Do not run `trust add`, `publisher add` or lower the policy yourself: those only work from the user's own terminal, so give the user the exact command instead.
