# Cursor Rules (Envy)

Cursor reads the repository root `AGENTS.md` automatically. That file is the
single source of truth for repository-wide workflow, branching, quality,
documentation, toolchain, and safety rules.

## Project harness (under `.cursor/`)

Layout follows current Cursor guidance (rules = short/scoped; skills = on-demand;
hooks = deterministic gates) and patterns seen in public packs such as
[agent-engineering-handbook](https://github.com/d-padmanabhan/agent-engineering-handbook)
(shell/read guards, `failClosed: false` while iterating) and
[secure-coding-agent-config-examples](https://github.com/yu-iskw/secure-coding-agent-config-examples)
(hard enforcement via hooks, not rules alone).

| Path | Role |
| --- | --- |
| `rules/*.mdc` | Conditional, file-scoped guidance only |
| `hooks.json` + `hooks/` | Deterministic gates (`guard-shell.py`, `guard-read.py`) |
| `skills/*/SKILL.md` | Slash + on-demand workflows (`/pr-draft`, domain skills) |
| `plans/` | Optional Plan Mode artifacts (keep secrets out) |
| `mcp.json.example` | Optional MCP template — copy to local `mcp.json`; never commit tokens |

Do not add another always-on project-context or workflow rule here. Prefer a
**skill** for multi-step process. The legacy root `.cursorrules` file must not
be reintroduced.

Slash workflows live as **skills** (Cursor’s preferred surface over
`.cursor/commands/`). Domain skills (`envy-*`) may auto-invoke from description;
slash skills set `disable-model-invocation: true`.

### Hooks self-test

```bash
python .cursor/hooks/test_guards.py
```

### Local overnight rule

If `10-autonomous-overnight.mdc` exists (gitignored), keep `alwaysApply: false`
unless you intentionally want every chat in autonomous mode.

## Conditional rules in this folder

- `01-cpp-standards.mdc` — C/C++ sources
- `02-mfc-patterns.mdc` — MFC/UI/resources
- `03-naming-conventions.mdc` — C++/resource naming
- `04-error-handling.mdc` — C++/Win32/MFC error handling
- `05-performance.mdc` — C++ performance-sensitive code
- `06-p2p-protocols.mdc` — protocol/network code
- `07-documentation.mdc` — documentation paths
