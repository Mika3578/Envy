---
name: envy-code-review
description: Reviews an Envy pull request as a reviewer and chooses the GitHub review state (APPROVED, COMMENTED or CHANGES_REQUESTED). Use when asked to review a PR, audit a diff, or judge merge readiness for develop. Not for answering reviews on your own PR (use envy-review-requests).
---

# Envy pull-request review

Judge the diff against root `AGENTS.md`, especially *Review guidelines*.

## Procedure

1. Read the PR body, the diff and the changed files around each hunk.
   Trace changed callers and callees, ownership, state transitions and
   early returns before judging a behavioural change.
2. Classify the risk (below) and check the evidence the risk requires.
3. Report each finding with file:line, severity (P0 breaks build, data or
   security; P1 likely bug or missing required evidence; P2 optional) and a
   concrete failure scenario. Drop findings you cannot tie to a scenario.
4. Do not repeat findings already answered on the PR; do not demand style
   changes that Format Check or `.clang-format` cover.
5. Choose the review state.

## Risk class

- **Governance**: the paths listed in `AGENTS.md` *Governance paths*.
  Reviewers load instructions and this skill from the PR head, so a bot
  approving them would authorize its own rules: never `APPROVED`.
- **High** (default): `Envy/**`, `HashLib/**`, `Plugins/**`, `Services/**`,
  `Remote/**`, `Installer/**`, build files, protocol, packet parsing, crypto,
  auth, threading, locking, memory lifetime. One such file makes the PR high
  risk; comment-only code diffs do not.
- **Low**: other `docs/**`, `Languages/**`, `changelog.d/**`,
  `.github/ISSUE_TEMPLATE/**`.

Use the classifier output when available. Map `low`, `normal` and `high` to
Low, Medium and High. Review at the highest applicable tier, including the
author's declaration and any uncertainty found in context. The classifier
output is advisory.

## Evidence required

- Bind each applicable control to the reviewed head. For a build that
  checks out a different commit, record the base, built SHA and artifact
  when applicable. Use PASS, FAIL, NOT_RUN or N/A and explain NOT_RUN and
  N/A. Draft deferrals, skipped jobs and neutral conclusions do not prove
  execution.
- Packet parsing and input validation: a regression test with boundary and
  malformed cases.
- Protocol or networking behaviour: test the changed behaviour and compare
  wire compatibility with the specification or a pinned reference client.
  `Wire-format impact: none` explains compatibility only.
- Crypto, auth, threading, locking, lifetime: targeted tests or an explicit
  validation of that risk; `Wire-format impact: none` does not cover them.
- Workflows, settings, installer: no permission growth, secret exposure or
  weakened protection; pinned actions.
- For Medium and High stateful changes, name the invariant before and
  after success and rejection. Exercise the production body or a seam that
  calls it. A helper test covers only its own contract.
- For High and Governance changes, record an independent check of the
  relevant failure paths and assumptions on the candidate HEAD. When that
  check is pending, record NOT_RUN and the reason. For a regression test,
  use a prior revision or a controlled negative case when practical.

## Review state

- `CHANGES_REQUESTED`: a P0/P1 finding; required evidence missing; a gate
  skipped or weakened; a governance change that weakens a rule.
- `APPROVED` only when all hold: not a Draft; not authored by a Copilot cloud
  agent; no governance path in the diff; required checks green on the head;
  branch up to date; no unresolved thread or outstanding
  `CHANGES_REQUESTED`; evidence present; Squash Commit Summary matches the
  final diff.
- Otherwise `COMMENTED`.

An approval is not proof of correctness; required checks stay independent.
