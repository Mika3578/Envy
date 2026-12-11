---
name: envy-pr-hygiene
description: >-
  Clean an Envy pull request for review: body template, review threads,
  authorship WARN/FAIL, Squash Commit Summary, Copilot request timing.
  Use when polishing a PR, preparing merge readiness, or after CI is green.
---

# Envy PR hygiene

Read root `AGENTS.md` (rules 12–16) and `.github/pull_request_template.md` first.

## Checklist

1. **Branch naming:** `type/short-kebab-summary` only — no `cursor/` / `claude/` prefixes.
2. **PR body:** single template; strip cubic / Sourcery / Claude / CURSOR_AGENT stacks; keep Squash Commit Summary current for the **final** head.
3. **Threads:** treat every open review thread on the current head (fix or justified reply), then resolve. Digest: `python .github/scripts/review-digest.py --pr <N> --print`.
4. **Authorship:** `python .github/scripts/check-agent-attribution.py --from <develop_sha> --to <head_sha>`. No AI `Co-authored-by` / `Generated with`. Prefer Mika GitHub noreply as commit author.
5. **Draft vs Ready:** agents must not mark Ready, apply `stage:live-test`, or enable squash auto-merge. Maintainer-only.
6. **Copilot:** request only when **not Draft**, required checks green, up to date with `develop`, threads treated — once per stable head: `gh pr edit <N> --add-reviewer copilot-pull-request-reviewer`.
7. **Privileged paths:** if the PR edits `AGENTS.md`, `.github/workflows/**`, `.github/skills/**`, rulesets/settings, Copilot must not be the sole counted approval.

## Output

Short status table: body / threads / authorship / CI / APPROVED / next action.
