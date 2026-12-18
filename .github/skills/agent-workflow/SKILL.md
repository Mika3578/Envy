---
name: envy-agent-workflow
description: Envy agent preflight — anti-4D, survey-before-add, Evidence @ SHA, thin adapters, optional private research root. Use before editing, adding helpers, or claiming validation done.
---

# Envy agent workflow (preflight)

Read root `AGENTS.md` first. Do not duplicate its global rules here.
Detail and examples: `docs/10_dev/ai-coding-guide.md`.

## When to use

Before modifying code, CI, docs policy, or helpers; before opening a parallel
PR; before declaring runtime/interop work done.

## Anti-4D (fail closed)

Stop or shrink the change if any applies without written justification:

1. **Duplication** — open PR / existing helper / script / test already covers it.
2. **Drift** — work left the stated objective.
3. **Deluge** — unrelated files, formatting sweeps, or re-encodes inflate the diff.
4. **Done-faking** — “done” lacks the right evidence class for the risk.

## Survey-before-add

Search `scripts/`, `tools/`, `tests/`, `Visual Studio/`, `.github/scripts/`,
`.github/skills/`, and `docs/` before adding a parallel helper, skill, or
docs mirror. Prefer extend-or-call. Keep tool adapters thin pointers to
`AGENTS.md`.

## Evidence @ SHA

For runtime / interop / live-test claims, use the PR template **Evidence @ SHA**
block (or an equivalent PR comment): tested SHA, artifact/provenance when
available, evidence state
(`verified` / `unverified` / `pending_operator` / `NOT_RUN` / `not_applicable`),
and scope. Dry-run, deferred Draft CI, and opcode presence are not live proof.

## Optional private research

If `.local/research/` or `ENVY_RESEARCH_ROOT` exists, read only. Never commit
private research, never require it in CI, never paste it into tracked files.

## Privileged paths

Edits under `AGENTS.md`, this skill tree, workflows, settings, rulesets, or
gate scripts are privileged governance — human review required
(`.github/skills/code-review/SKILL.md`).
