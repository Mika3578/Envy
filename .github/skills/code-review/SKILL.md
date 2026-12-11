---
name: envy-code-review
description: Review Envy pull requests against AGENTS.md. Use when reviewing a PR, deciding APPROVED versus CHANGES_REQUESTED, or checking merge-readiness for develop.
---

# Envy pull-request review

Read root `AGENTS.md` before commenting or submitting a review. Do not
duplicate those global rules here.

**Single procedure:** this skill is the only review procedure on `develop`.
Do not maintain a parallel checklist in adapters or a second skill copy.
If a later PR relocates skills under `.agents/skills/`, **port these sections
once** into that home and delete the duplicate — do not land two competing
rewrites of the same procedure.

An **approval assessment** ("ready to approve") is not an `APPROVED` review
and does not satisfy Protect develop. Submit `APPROVED` only when the
gates below hold and repository Copilot approval settings allow it.

## When to run (request timing)

Maintainers and agents request Copilot Code Review only when the pull
request is **mergeable** toward `develop` (**not a draft** — no agent or
maintainer review request in Draft; cheap CI and thread treatment only,
required Protect
develop checks green, branch up to date with `develop`, no outstanding
`CHANGES_REQUESTED` that still applies) **and every review comment thread
on the current head is treated** (`AGENTS.md` §5 *Review comment
handling*: fix or justified reply, then resolve on GitHub). Request **one**
Copilot review on that stable head — not while untreated threads remain and
not after every partial fix batch (Copilot review-on-push stays off in
Protect develop by design). Re-request only when a **new head** requires it
and treatment is complete again.

## Correction agents (must not request reviews in Draft)

Repository correction/stabilizer agents treat review threads and push fix
batches; they **do not** request Copilot Code Review, other review products,
or human reviewers while the pull request is a **draft**, and they do not
approve or merge. Request Copilot only from a maintainer (or one explicit
final step after **Ready**) when `AGENTS.md` §5 *Review and Copilot economy*
pre-request checklist is satisfied.

## Review outcome (must use GitHub review state)

- **No blocking findings** on the current head **and** every condition in
  **Submit `APPROVED` when** below is satisfied: submit a real GitHub
  **`APPROVED`** review. Do not stop at overview comments, nit-only threads,
  or a verbal "looks good". GitHub’s default review type is **Comment**; with
  repository **Auto-approval** enabled, Copilot must leave an **`Approve`**
  review event on GitHub, not only the overview **approval assessment** (see
  [GitHub Docs — Pull request approvals from Copilot](https://docs.github.com/en/copilot/how-tos/agents/copilot-code-review/using-copilot-code-review#pull-request-approvals-from-copilot)).
- **Blocking findings:** submit **`CHANGES_REQUESTED`** and/or actionable
  inline comments. Do not **`APPROVED`** until they are fixed or explicitly
  withdrawn and mergeability returns; then re-review and **`APPROVED`** when
  clean.

## Risk class

Align author **Risk level** (LOW / MEDIUM / HIGH) with the path-derived
calculated `risk_level` from `classify-changes.sh` (`low` / `normal` /
`high`). MEDIUM ↔ `normal`. Calculated risk is path-only; title, body, and
labels cannot lower it. The author may **raise** the declared tier;
**declared risk must not reduce calculated risk**. Uncertainty or mixed
paths ⇒ raise. Flag a lower declaration as a process defect (blocking once
classifier enforcement lands; review comment until then). `risk_level`
remains advisory until a separate reviewed policy enforces it.

**Low-risk (docs/i18n/adapters):** `docs/**`, `*.mdc`,
`.github/ISSUE_TEMPLATE/**`, `.github/CONTRIBUTING.md`,
`.cursor/**`, `.continue/**`, `.clinerules`, `.windsurfrules`,
`.cursorrules`, `Languages/**`, `CHANGELOG.md`, `MODERNIZATION.md`.

**Privileged governance (never Copilot-only approval):** `AGENTS.md`,
`.github/copilot-instructions.md`, `.github/skills/**`,
`.github/settings.yml`, `.github/workflows/**`, `.github/rulesets/**`,
and `.github/scripts/` files that classify changes, audit rulesets, or
otherwise define merge/review/CI gate policy. Copilot loads instructions
and this skill from the **PR head**; an `APPROVED` from Copilot on a PR
that edits those files is a self-authorization loop. When **any** such
path changes: do **not** submit `APPROVED` — use `COMMENTED` or
`CHANGES_REQUESTED` and require an independent human (non-Copilot)
approval. Repository Copilot path allowlists must exclude these paths
(`docs/10_dev/devsecops-envy.md`).

**Default — high-risk code/infra:** every other path, including
`Envy/**`, `HashLib/**`, `Plugins/**`, `Services/**`, `TorrentEnvy/**`,
`Visual Studio/**`, `scripts/**`, `Remote/**`, `Unpacker/**`,
`SkinBuilder/**`, `Repository/**`, installer, protocol, crypto, auth,
networking, packet parse, threading, locking, memory, and root
build/version files. Unclassified paths use this class; do not treat
them as low-risk.

If **any** changed file is high-risk, treat the whole pull request as
high-risk, **except** comment-only diffs on code/infra paths (not on
privileged governance files). Copilot cloud-agent authored PRs: comment
and request a human; do not `APPROVED`.

## Contextual review (always)

Before judging the hunk alone, inspect enough surrounding context:

1. **Callers / callees** of changed APIs (who assumes success, EOF, or
   ownership).
2. **Ownership** (who `new`/`Release`/`delete[]`s; complementary paths).
3. **State before / after** on failure and success (pointers, sizes,
   group membership, flags).
4. **Error / early-return paths** and teardown order (mutate-after-validate
   vs free-before-validate).
5. **Tests vs production types** — helper-only coverage does not prove
   object invariants (see PR template *Behavioural evidence*).
6. **Named invariants** on success and on reject (state, membership,
   lock order, wire encoding, identity form). A missing invariant on a
   MEDIUM/HIGH stateful change is missing evidence.

## Behavioural evidence states

Require the PR body's behavioural table (or equivalent) to name the
**candidate HEAD SHA** and mark each control **PASS** / **FAIL** /
**NOT_RUN** / **N/A** with a reason for NOT_RUN/N/A. Do not accept PASS
inferred from a green required context, Draft deferral, skip, neutral
bot result, or helper-only smoke when a production object owns state.
Evidence from a prior tip, a test-merge SHA, or a squash preview does
not cover the reviewed HEAD. After a new push, previous SHA-bound rows
are stale until re-recorded.

**Production-path** PASS requires the test to execute the production
function or type (or a seam that calls that same body). Helper
predicates and copied models are not production-path evidence.

The historical classes each control is intended to surface are listed
once in `docs/10_dev/pr-workflow.md` (*Control catch map*). Do not copy
that table into adapters.

## Independent reviewer vs AI advisory

- **Independent review** is a review of the **exact HEAD SHA** by
  someone who did not author that change. Record the reviewed SHA.
  A review of an earlier SHA does not cover a later push.
- **Independent reviewer** for a counted approval remains the rule in
  `AGENTS.md` rule 12: a non-author human `APPROVED`, or Copilot
  `APPROVED` only when repository settings allow approve+count **and**
  no privileged governance path is in the diff. This skill does not
  change who may approve.
- Privileged governance paths still require an independent human
  (non-Copilot) `APPROVED`. Independent review of behaviour is not
  itself that approval.
- **AI advisory** (CodeRabbit, Cubic, Sourcery, Copilot summary /
  comment-only, approval *assessment*): useful findings only — **never**
  a counted human approval, never the independent-review row, and never
  a substitute for required CI.
- Copilot `APPROVED` is still **not** proof of behavioural correctness.
- HIGH (and privileged governance) changes need the independent review
  row filled for that HEAD, or an explicit NOT_RUN reason. Advisory
  comments do not satisfy it.

## Adversarial validator (HIGH only)

For author/classifier **HIGH** (or privileged governance) PRs, a separate
contradictory pass is required before Ready / squash: maintainer or a
**different** agent conversation with an explicit “try to break” charter.
Checklist: named invariants, ownership on failure, state after reject,
production-path tests, lock order where locks nest, wire-format / crypto
/ identity encoding, classifier vs template risk match, evidence bound
to this HEAD. Do **not** run this pass on every LOW/MEDIUM PR (cost
control). The contradictory pass is not an approval and does not replace
independent human approval on privileged paths.

## Finding taxonomy

Label each finding in comments:

| Label | Meaning | Typical outcome |
| --- | --- | --- |
| **confirmed bug** | Reproducible defect or broken invariant with evidence | `CHANGES_REQUESTED` until fixed |
| **potential risk** | Plausible hazard; needs fix or explicit accepted risk | Block HIGH merge until addressed or justified |
| **false positive** | Claimed defect disproven by contract/callers/tests | Reply with evidence; do not “fix” |
| **optional improvement** | Footgun or cleanup; current callers safe | Non-blocking; do not inflate as bug |

## Evidence by risk

- **Protocol / packet parse / networking:** a regression or protocol
  comparison, **or** `Wire-format impact: none` when the change cannot
  affect the wire. Prefer production-path / failure-path tests over
  helper-only smokes when mutable state is involved. Wire encoding and
  identity-form invariants belong in the named-invariant row.
- **Crypto, authentication, threading, locking, memory lifetime:**
  targeted tests or an explicit validation of that risk, including lock
  order when acquisitions nest. `Wire-format impact: none` is **not**
  enough.
- **Workflows / `.github/settings.yml` / installer / other code/infra:**
  targeted CI or security validation (required checks green; no secrets,
  permissions, or protection weakening). Wire-format text is not enough.
- **Privileged governance:** required CI green, and the diff must not
  reduce required approvals, required checks, Copilot self-approval bans,
  or quality gates. Tightening/clarifying is OK. Weakening is
  `CHANGES_REQUESTED`. Copilot must **not** submit `APPROVED` when any
  privileged governance path changes — even if the UI allowlist would
  allow counting — because the skill and instructions are PR-controlled.
  Manual squash merge stays required (`AGENTS.md` rule 16).

## Submit `APPROVED` when all of the following hold

- The pull request is not a draft and is not Copilot-authored.
- **No privileged governance path** is in the diff (see Risk class). If any
  is present, stop at `COMMENTED` / `CHANGES_REQUESTED` and require a human.
- Required Protect develop checks are green. If CI is still running, wait.
- No unresolved review threads and no outstanding `CHANGES_REQUESTED`.
- Squash Commit Summary in the PR body matches the final head and satisfies
  `AGENTS.md` rule 16 (issue reference + concise bullets; no process-only text).
- The change does not disable, skip, relabel, or weaken a required
  build/test/static-analysis/security/quality gate.
- Low-risk PRs: docs match the live Protect develop ruleset.
- High-risk PRs: the matching evidence class above is present, no
  blocking defect exists, and the HIGH adversarial checklist was considered
  (or an explicit maintainer note records the contradictory pass).
- Behavioural evidence names the reviewed HEAD SHA and uses PASS / FAIL /
  NOT_RUN / N/A honestly (no PASS inferred from green-but-deferred checks).
- MEDIUM/HIGH stateful code names the invariants and records production-path
  and failure-path rows, or a justified N/A.
- HIGH evidence includes the independent-review row for this HEAD, or an
  explicit NOT_RUN reason. Advisory bot output does not fill that row.
- Declared risk is not lower than calculated `risk_level` when known.
- Do not treat CodeRabbit, Amazon Q, Sourcery, Cubic, or an approval
  *assessment* as an approval. AI review is **never** a human approval.
  A Copilot `APPROVED` review is not proof of correctness; required CI and
  security checks stay independent.

## Submit `CHANGES_REQUESTED` when

- A required gate is missing, skipped, or bypassed.
- A blocking defect, unsafe parse, or undocumented wire-format change exists.
- Protocol high-risk change lacks protocol evidence or a justified
  `Wire-format impact: none`.
- Crypto/auth/threading/locking/memory change lacks targeted validation.
- MEDIUM/HIGH code change claims helper-only tests as behavioural PASS for
  production-path or production-object state, or omits SHA-bound
  PASS/FAIL/NOT_RUN/N/A rows without justification.
- MEDIUM/HIGH stateful change omits named invariants, or binds evidence to
  a SHA other than the reviewed HEAD.
- HIGH change treats advisory review as the independent review of this HEAD.
- Declared risk is lower than the calculated path-derived `risk_level`.
- Workflow/infra/settings.yml or other unclassified code/infra change
  lacks targeted CI/security validation.
- Privileged governance change weakens merge gates or self-approval bans.
- Any privileged governance path is in the diff and the only proposed
  counted approval would be Copilot (leave `COMMENTED`; human required).
- Branch naming uses a tool/agent prefix (`cursor/`, `claude/`, …).
