<!-- One concern per PR. Title: `type(scope): imperative summary`.
Delete lines that do not apply; keep this body true after every push.
Guide: .agents/skills/envy-pr-workflow/SKILL.md (Size and splitting,
Writing the description). -->

## Summary
- Why now? (the problem, with `Fixes #n` when there is an issue)
- What changed? (the approach, and alternatives rejected)

## Reviewer guide
- Start with:
- Skim (generated, moved or mechanical files):
- Feedback wanted:
- Size: one concern; if above 400 changed lines or 25 files, why it cannot be split:

## Scope
- [ ] Code
- [ ] Docs
- [ ] CI/Tooling
- [ ] Security
- [ ] Dependencies

## Risk (classifier: low / normal / high)
- Wire-format impact: none / see validation
- Breaking changes:
- Security impact:

## Validation
Record the reviewed head and the outcome of each applicable check using
PASS, FAIL, NOT_RUN or N/A. Give the reason for NOT_RUN and N/A. This
template does not define a behavioural review table. When a change needs
behavioural evidence, follow the canonical code-review procedure.

### Runtime / interoperability (when needed)
Use `stage:live-test` only when manual Envy runtime, installer, UI, or interop
validation is required. Docs-only, workflow-only, test-only, and safe mechanical
PRs do not need a live ENVY run.

- Tested HEAD / artifact (if applicable):
- [ ] Manual runtime validation performed (only when this PR needs it)

## Docs and changelog
Update the docs that describe what changed, and add a `changelog.d/` fragment
for a user-visible change (`changelog.d/README.md`). The **PR policy** check
enforces both. When nothing needs to change, keep the line and give the reason;
otherwise delete it:

Docs: none - <reason>
Changelog: none - <reason>

## Merge notes
- [ ] Required deterministic CI green for applicable paths
- [ ] Review threads resolved
- [ ] Governance/ruleset PRs: maintainer will apply ruleset patch after merge (no auto-merge on this PR)

## Squash Commit Summary
Paste this into the GitHub squash **Extended description** at merge
(`.agents/skills/envy-pr-workflow/SKILL.md`, *Squash Commit Summary*). Keep it short; do not copy the full PR body.

Issue reference: `Fixes #...` / `Closes #...` / `Related to #...` / `None`

- Root problem:
- Resulting behavior:
- Compatibility / security / reliability (if any):
- Regression coverage (if any):

## Checklist
- [ ] One concern; refactors, moves and formatting are in separate PRs
- [ ] I read the whole diff myself: no accidental, debug or drive-by changes
- [ ] No personal emails; no forged bot identities; avoid AI promo signatures (`AGENTS.md` *Never*)
- [ ] Tests added/updated where practical
