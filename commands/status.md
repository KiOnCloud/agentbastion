---
description: Show agentbastion mode, trust, revocation and recent decisions
allowed-tools: Bash(node:*)
---

Run `node "${CLAUDE_PLUGIN_ROOT}/bin/agentbastion.js" status` and summarise it for the user in a few lines: the mode, whether Jev is on, trusted publishers, user trust entries, revocation status and what was allowed, reviewed or blocked in the last 24 hours.
