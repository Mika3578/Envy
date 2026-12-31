# Claude Code - Envy repository

Root [`AGENTS.md`](./AGENTS.md) is the canonical repository-wide rule set.
Read and follow it before acting. Do not maintain a second copy of repository
workflow, toolchain, style, quality, protocol, or documentation rules here.

Use the canonical project/status/protocol documents linked from `AGENTS.md`
for task-specific context. Tool-specific behavior may be added here only when
it is genuinely Claude-specific.

## Claude-specific privacy notes

- Committed [`.claude/settings.json`](./.claude/settings.json) sets
  `attribution.commit` / `attribution.pr` to empty strings and
  `attribution.sessionUrl` to `false` so Claude Code CLI/Desktop omit commit
  trailers, the standard PR footer, and cloud session links when those settings
  are loaded.
- **Claude Projects / cloud threads are a separate path.** Their session
  prompts historically require a hidden HTML attribution comment and a
  `Requested by … project thread` line with a private `claude.ai` URL. That
  injection is **not** controlled by local `attribution.pr: ""` alone. Never
  leave those lines, personal display names, or session/thread identifiers in
  a public PR body. Strip them before finishing; repository CI fails on them
  (`AGENTS.md` rule 16).
- Prefer a human GitHub noreply identity. Do not add AI `Co-authored-by` or
  promotional `Generated with Claude` signatures.
