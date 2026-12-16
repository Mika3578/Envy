# AI coding guide

Status: active
Last updated: 2026-12-16
Scope: Entry point for AI-assisted development on Envy.
Source of truth: `AGENTS.md`, live GitHub state, and the canonical docs linked below.

## Canonical rules

Root [`AGENTS.md`](../../AGENTS.md) is the single source of truth for
repository-wide AI and contributor workflow rules. It defines the mandatory
preflight, branch/PR policy, toolchain, quality gates, protocol evidence,
documentation sync, and merge requirements.

Do not copy those rules into tool-specific guides. When policy changes, update
`AGENTS.md` first.

## Tool adapters (keep thin)

- Cursor automatically reads `AGENTS.md`; `.cursor/rules/*.mdc` contains
  conditional file-scoped guidance only.
- GitHub Copilot: `.github/copilot-instructions.md` is a thin adapter.
- Claude Code: `CLAUDE.md` is a thin adapter.
- Cline/Windsurf/Continue adapters point back to `AGENTS.md`.
- Aider explicitly loads `AGENTS.md` from `.aider.conf.yml`.
- Skills under `.github/skills/` add task-scoped checklists; they must not
  become a second copy of `AGENTS.md`.

The legacy root `.cursorrules` and the duplicate
`.github/agents/my-agent.md` are intentionally removed.

When adding or editing a tool adapter, keep it a **pointer** (plus tool-only
quirks). Do not restate branch, merge, authorship, or protocol policy there.

## Working sequence

Before editing, use the preflight in `AGENTS.md`: inspect current `develop`,
open PRs/issues, recent commits, CI/rulesets, relevant code/tests, and primary
protocol/spec sources. Classify overlapping work before starting anything new.

Prefer the smallest compatible change with explicit validation. Network/file
input is untrusted. Protocol changes require evidence appropriate to their
risk: regression tests, boundary/malformed cases, primary-spec comparison, and
reference-client comparison where relevant.

Also apply the **anti-4D** and **survey-before-add** checks below, and cite
runtime proof with **Evidence @ SHA** when applicable.

## Anti-4D checklist

Use this before opening a PR, adding helpers, or declaring work done. Each
**Ask** is a failure condition: if the answer is **yes**, fail the check
unless you record an explicit written justification.

| # | Failure mode | Ask (yes = fail) |
| ---: | --- | --- |
| 1 | **Duplication** | Does an open PR, existing helper, script, test, or doc already own this change? |
| 2 | **Drift** | Did the diff grow beyond the stated objective (extra networks, refactors, drive-bys)? |
| 3 | **Deluge** | Is the diff a flood of unrelated files, formatting sweeps, or re-encodes rather than one reviewable coherent batch? |
| 4 | **Done-faking** | Is “done” claimed without the right evidence class (tests, CI, Evidence @ SHA), relying only on code presence or a dry-run? |

Stop and shrink or retarget when duplication, drift, or deluge appears. Do not
mark Ready, claim live interop, or advertise protocol capabilities on incomplete
evidence (`docs/10_dev/status.md` vocabulary; interop three-axis model in
`tools/interop/README.md`).

## Survey-before-add

Before creating a new script, helper, workflow fragment, skill, or docs mirror:

1. Search existing trees: `scripts/`, `tools/`, `tests/`, `Visual Studio/`,
   `.github/scripts/`, `.github/skills/`, and nearby docs under `docs/`.
2. Prefer extending or calling what already exists over a parallel copy.
3. If overlap exists but is unsuitable, document why in the PR — do not silently
   fork policy or helpers into tool-specific files.
4. Keep new always-on agent context out of `.cursor/rules/`; put global rules in
   `AGENTS.md` and detail in linked docs/skills.

## Evidence @ SHA convention

When a change needs runtime, installer, UI, or interop proof — or when reporting
live-test / operator results — attach a short **Evidence @ SHA** block on the PR
(template section) or in a PR comment. Align evidence words with
`tools/interop/README.md` and `docs/10_dev/status.md`:

| Field | Guidance |
| --- | --- |
| SHA | Full or unambiguous short commit of the **tested** head (not an unrelated tip). |
| Artifact | Link or name of the binary / `artifact-provenance.json` / log pack when available. |
| Evidence state | `verified` / `unverified` / `pending_operator` / `NOT_RUN` / `not_applicable`. |
| Scope | What was actually exercised (commands, platforms, peers). |

Example shape:

```text
Evidence @ abcdef012345
- Artifact: artifact-provenance.json (Envy.exe SHA256 …) / operator pack link
- Evidence state: pending_operator
- Scope: Windows x64 Release; ED2K Hello honesty table only
```

Rules of use:

- Docs-only, workflow-docs, or policy PRs may use `not_applicable` and skip
  runtime artifacts.
- Harness dry-run, Draft deferred build contexts, opcode tables, and “code
  exists” are **not** `verified` live evidence.
- A later push invalidates prior runtime attestation until reassessed
  (`AGENTS.md` §5).
- Squash Commit Summary stays concise and technical; put the detailed Evidence
  block in the PR body or comment, not in process-only squash text.

## Optional private research root

Maintainers and agents may keep **private**, gitignored research under:

- Default: `<repo>/.local/research/` (covered by `/.local/` in `.gitignore`)
- Override: set `ENVY_RESEARCH_ROOT` to another absolute directory with the same
  role (handoffs, clones, notes)

Discovery only:

- If that tree exists, agents may read its entry docs (for example
  `AGENT_GUIDE.md`) and handoffs for context.
- Never `git add` private research, never paste private notes or machine-local
  absolute paths into tracked files, and never make CI or required checks depend
  on `ENVY_RESEARCH_ROOT`.
- Session notes stay in `.local/DEV_TRACKER.md` (gitignored). Strategic status
  remains in `docs/DEVELOPMENT_PLAN.md` and `docs/10_dev/status.md`.

## Canonical context

- [Development plan](../DEVELOPMENT_PLAN.md)
- [Current implementation status](status.md)
- [Architecture](../20_arch/architecture.md)
- [Protocol references](../30_protocols/REFERENCE_IMPLEMENTATIONS.md)
- [Agents and automation](agents-and-automation.md)
- [DevSecOps map](devsecops-envy.md)
- Skill: [`.github/skills/agent-workflow/SKILL.md`](../../.github/skills/agent-workflow/SKILL.md)
