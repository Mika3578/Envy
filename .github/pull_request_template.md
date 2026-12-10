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
Author declaration. Must **not** be lower than `.github/scripts/classify-changes.sh`
(`low` / `normal` / `high`). Map: LOW↔`low`, MEDIUM↔`normal`, HIGH↔`high`.
Do not self-downgrade when paths are mixed or uncertain — raise one level.

- [ ] LOW
- [ ] MEDIUM
- [ ] HIGH

## Risk details
- Wire-format impact: none / see validation
- Breaking changes:
- Security impact:

## Behavioural evidence
Required for MEDIUM/HIGH **code** changes (protocol, ownership, state, memory,
networking). Mark N/A with a one-line reason for docs-only / pure CI-config /
mechanical PRs. Helper-only unit tests are **not** enough when a production
type owns mutable state.

- [ ] Production-object test (exercises the real type/state, not only a helper) — or N/A:
- [ ] Failure-path / state-sequence test (reject / early-return / teardown order) — or N/A:
- [ ] Callers / ownership reviewed (who frees, who closes, group membership) — notes:
- [ ] Security fix: how CI or review could have caught this earlier (missing test class, classifier gap, helper-only coverage, no contradictory HIGH pass) — or N/A:

## Validation
List exact commands/checks run and outcomes.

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
