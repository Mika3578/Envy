# Cursor rules (Envy)

Cursor reads root `AGENTS.md` (global rules) and discovers the skills in
`.agents/skills/` (and the generated stubs in `.claude/skills/`, so a skill
may be listed twice; both lead to the same file). The files here are
**file-scoped** rules attached by glob only (`alwaysApply: false`, empty
`description`, comma-separated `globs`):

- `01-cpp.mdc` - C/C++ sources: language level, ownership, MFC, errors,
  performance
- `02-mfc-resources.mdc` - `.rc` / `Resource.h`: resource de-duplication
- `06-p2p-protocols.mdc` - protocol and network sources: points to
  `envy-protocol-change`
- `07-documentation.mdc` - documentation paths

These `.mdc` files are the source for the other tools' path rules:
`python3 .github/scripts/check-agent-config.py --write` generates
`.claude/rules/<name>.md` (Claude Code, `paths:`) and
`.github/instructions/<name>.instructions.md` (Copilot, `applyTo:`). Edit
the `.mdc` file, never a generated copy; CI fails on drift. Do not add
always-on rules or copies of `AGENTS.md` here.
