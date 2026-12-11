## Summary
- What changed?
- Why now?

## Scope
- [ ] Code
- [ ] Docs
- [ ] CI/Tooling
- [ ] Security
- [ ] Dependencies

## Risk level
Path-derived calculated risk comes from `.github/scripts/classify-changes.sh`
(`risk_level=low|normal|high`). Map: LOW↔`low`, MEDIUM↔`normal`, HIGH↔`high`.
Author declaration may **raise** the tier (including under uncertainty) but
**must not reduce** the calculated tier. Title, body, and labels cannot lower
it. Until classifier enforcement lands, treat mismatch as a review defect.

- [ ] LOW
- [ ] MEDIUM
- [ ] HIGH
- Calculated `risk_level` (from classify job / local script): `low` / `normal` / `high` / unknown

## Risk details
- Wire-format impact: none / see validation
- Breaking changes:
- Security impact:

## Behavioural evidence
Bind every row to the **candidate HEAD SHA** under review (not a prior tip,
test-merge SHA, or squash preview). States: **PASS** | **FAIL** | **NOT_RUN** |
**N/A** (reason required for NOT_RUN/N/A). Never infer PASS from a green
required check, skip, neutral conclusion, helper-only unit test, or review
summary. Required for MEDIUM/HIGH **code** changes; docs-only / pure
CI-config / mechanical PRs use N/A with a one-line reason.

Production-path means the test executes the production function or type
that owns the state (or a seam that calls that same body). A helper,
predicate, or copied model is not production-path evidence.

Candidate HEAD SHA:

| Control | State | Evidence (command, log, artifact) or reason |
| --- | --- | --- |
| Invariants named (success and reject: pointers, sizes, membership, lock order, wire encoding, identity form) | PASS / FAIL / NOT_RUN / N/A | |
| Production-path test (real type/state, not helper-only) | PASS / FAIL / NOT_RUN / N/A | |
| Failure-path / state-sequence (reject, early-return, teardown) | PASS / FAIL / NOT_RUN / N/A | |
| Callers / ownership / lock order reviewed | PASS / FAIL / NOT_RUN / N/A | |
| Independent review of this HEAD (non-author; advisory bots do not fill this row) | PASS / FAIL / NOT_RUN / N/A | |
| Security fix: how CI/review could have caught this earlier | PASS / FAIL / NOT_RUN / N/A | |

Historical regressions these rows are meant to surface are listed in
`docs/10_dev/pr-workflow.md` (*Control catch map*). Cite the matching row
when a change touches the same class of defect.

## Validation
List exact commands/checks run and outcomes. Prefer the same PASS / FAIL /
NOT_RUN / N/A vocabulary for Windows builds, EnvyTests, and manual runtime.

### Runtime / interoperability (when needed)
Use `stage:live-test` only when manual Envy runtime, installer, UI, or interop
validation is required. Docs-only, workflow-only, test-only, and safe mechanical
PRs do not need a live ENVY run.

- Tested HEAD / artifact (if applicable):
- [ ] Manual runtime validation performed (only when this PR needs it)

## Merge notes
- [ ] Required deterministic CI green for applicable paths
- [ ] Review threads resolved
- [ ] Governance/ruleset PRs: maintainer will apply ruleset patch after merge (no auto-merge on this PR)

## Squash Commit Summary
Paste this into the GitHub squash **Extended description** at merge
(`AGENTS.md` rule 16). Keep it short; do not copy the full PR body.

Issue reference: `Fixes #...` / `Closes #...` / `Related to #...` / `None`

- Root problem:
- Resulting behavior:
- Compatibility / security / reliability (if any):
- Regression coverage (if any):

## Checklist
- [ ] Changes are scoped and reviewable
- [ ] No personal emails; no forged bot identities; avoid AI promo signatures (`AGENTS.md` rule 16)
- [ ] Tests added/updated where practical
- [ ] Documentation updated when behavior or policy changed
- [ ] Changelog updated for user-visible changes
