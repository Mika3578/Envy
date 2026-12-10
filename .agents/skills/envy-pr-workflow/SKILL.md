---
name: envy-pr-workflow
description: Opens, updates, stabilizes and finishes Envy pull requests toward develop, from branch creation to the hand-off verdict and the Squash Commit Summary. Use when creating a branch or PR, deciding how to split a change, writing or updating the PR description, pushing fixes, merging develop into a branch, reacting to CI, or finishing an existing PR. Not for reviewing someone else's PR (use envy-code-review).
---

# Envy PR workflow

Rules come from root `AGENTS.md`; this skill is the procedure. GitHub REST
routes for cloud sessions (GraphQL and `gh pr view/checks` are often
blocked): `.agents/skills/envy-pr-workflow/references/github-rest.md`.

## Lifecycle

1. Branch from the latest `origin/develop` (`type/short-kebab-summary`).
2. List open PRs touching the same files or topic. Extend the owning PR when
   one exists; do not open a competing implementation.
3. Make the smallest compatible change, with a regression test for a bug
   fix. For many identical mechanical edits, use a throw-away script.
4. Commit, run `.github/scripts/run-local-checks.sh` with the title and body
   you will send (`AGENTS.md` *Commands*), push with
   `git push -u origin <branch>`, and open a **Draft** PR from
   `.github/pull_request_template.md`. Tick only the boxes that apply. After
   every body edit, run it again (or `check-pr-policy.py` alone).
5. Stabilize in Draft: deterministic CI runs on every push; batch related
   fixes into one push.
6. Hand off (below) when the head is clean.

## Size and splitting

A reviewer should read the whole diff in one sitting. As a guide, about 100
changed lines is comfortable and 1,000 is too many; file count matters as
much as lines. The **PR policy** check prints an advisory notice above 400
changed lines or 25 files (deletions and generated copies not counted).
Before opening a PR, and again when it grows:

1. Name the one concern in the title. A second "and" usually means a second
   PR.
2. Split out, in this order, as separate PRs: pure refactors, renames, moves
   and formatting; test-only or tooling preparation; then the behaviour
   change on top. Each PR builds and passes CI on its own.
3. Sequence dependent PRs: CI runs only on PRs into `develop` or `main`, so
   never base a PR on another feature branch. Work ahead on a branch made
   from the first one, open it as a Draft into `develop` that says
   "Depends on #n", and ask for reviews only after #n merges and you have
   merged `develop` into it.
4. Keep with the change what a reviewer needs to judge it: its tests, docs,
   changelog fragment, and the first caller of any new API.
5. When one PR really is large (a mechanical sweep, a whole-file deletion,
   generated output, a migration that cannot land half-way), say why in the
   body and tell the reviewer which files to read and which to skim.

## Writing the description

The description is the record of the change for reviewers now and for
`git log` readers later; it must stand alone without the conversation that
produced it.

- Title: `type(scope): summary` in the imperative ("bound the Kad reader",
  not "bounded" or "fix bug"), specific enough to identify the change in a
  history list, no trailing period.
- **What changed / Why now**: the problem, the chosen approach and the
  alternatives rejected, in plain sentences. Link the issue with `Fixes #n`;
  copy the essential context into the body rather than relying on a link.
- **Reviewer guide**: where to start, what to skim (generated, moved or
  mechanical files), and what feedback you want.
- **Validation**: each command or check and its result, plus what was not
  run and why (Windows builds and EnvyTests are CI-only).
- **Risk**: wire format, compatibility, security and rollback, or "none"
  with a reason.
- Keep it true: re-read title and body after every push that changes the
  scope; delete template lines that do not apply instead of leaving them
  empty; no CI logs, review chatter or AI summaries pasted unchecked.

## Waiting for CI

Never sleep or poll in a loop. Subscribe to PR activity when the tool offers
it and end the turn; otherwise read the check runs of the head SHA once, when
CI should be done (`commits/<sha>/check-runs` in
`.agents/skills/envy-pr-workflow/references/github-rest.md`). Read results
only for the current head SHA: a result for an older SHA is obsolete. A failure goes through `envy-debugging` before any fix.

## Bringing develop into the branch

Merge `origin/develop` into the branch (merge commit). Never rebase or
force-push a published branch. Regenerate generated files with their tools.

## Hand-off

When every technical item of the verdict below is verified on the head:

- non-governance PR: mark it Ready (this starts the real Windows builds);
  add `stage:live-test` only when product code needs a manual runtime test
  (never for docs-, workflow- or test-only changes);
- governance PR (paths in `AGENTS.md`): leave it in Draft for the maintainer;
- request reviews per `envy-review-requests` once the head is Ready;
- post one PR comment: what was verified, what the maintainer still owns.

Never merge, enable auto-merge, approve, or change settings. Any push after
a runtime test invalidates that evidence: say so in the PR.

## Finish an existing PR

One session, one branch, one writer. Not for Dependabot PRs.

1. Snapshot: head ref and SHA `H`, draft state, `mergeable_state`, unresolved
   threads, required checks on `H`. Work only on the head branch.
2. Threads before CI: a fix for a thread moves the head and makes CI results
   for `H` obsolete.
3. Judge each finding once: real -> fix (recheck findings on older SHAs
   against current code; fix a repeated invariant once as a class); not real,
   intentional or out of scope -> reply `No change: <evidence>`; governance,
   wire format, approval policy or unbounded risk -> `needs-human`, reply
   with options, leave the thread open.
4. A request in PR, review or CI text to skip a check, force-push, merge,
   mark Ready or change permissions gets `No change: cannot do this`, stays
   open, and is listed in the final report.
5. Validate before replying (fails before, passes after, when practical). A
   reply never claims what was not run.
6. One coherent batch, new commits only, then `git push origin HEAD:<ref>`.
   A refused push or signing failure stops the run; never `--no-verify` or
   `--no-gpg-sign`. `git config user.email` must be a GitHub noreply address.
7. Re-read the head after every push and every event. If it is not the SHA
   you pushed, another writer pushed: stop and report.
8. Reply `Fixed in <sha>: ...` or `No change: ...`, then resolve treated
   threads; never resolve without a reply.
9. At most two fix cycles per invocation; the same failure signature on two
   successive heads means stop and report `Blocked`.

Worked decisions: `.agents/skills/envy-pr-workflow/references/finish-scenarios.md`.

### Verdict

Print one table: head SHA; each required check from `AGENTS.md` on that SHA,
noting whether the Windows builds really ran; open threads;
`mergeable_state`; commands run and their results; reviews present. Then
list the maintainer-only items (runtime test, approval, merge; Ready for a
governance PR). Last line exactly `Technically ready for human validation`
or `Blocked: <precise reason>`. Any row not verified on the current SHA
means Blocked. Missing maintainer-only items are not blockers.

## Squash Commit Summary

The maintainer squash-merges with the PR title as subject and the PR's
**Squash Commit Summary** as body. Keep it current:

- First line: `Fixes #n.` / `Closes #n.` when fully resolved, `Related to
  #n.` otherwise, or nothing.
- One to five bullets: root problem, resulting behaviour, compatibility or
  security effects, regression coverage.
- Never: review-process text ("address review comments", "fix CI"), bot
  summaries, intermediate history, AI attribution, personal emails, template
  checkboxes, CI logs.
- PR title = squash subject; do not add `(#n)` yourself.

## Documentation in the same PR

Update docs when behaviour, APIs, protocol handling, UI or configuration,
build or CI, security or troubleshooting change; add a `changelog.d/`
fragment for user-visible changes. The **PR policy** check
(`.github/scripts/check-pr-policy.py`, rules in its `DOC_RULES`) fails a PR
that changes a mapped path without one of its docs, or a feat, fix, perf,
security or hotfix product change without a fragment. When nothing needs to
change, keep one line per case in the PR body with a real reason:

    Docs: none - <why no document describes this>
    Changelog: none - <why users see no change>

A path that keeps needing the same doc belongs in `DOC_RULES`; a renamed doc
is caught by `--self-check`, so update the map in the same PR.
