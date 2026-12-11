---
name: pr-draft
description: >-
  Creates or updates a Draft pull request to develop for the current Envy
  feature branch using gh and the repository PR template. Use when the user
  asks to open a draft PR, /pr-draft, or publish agent work for CI.
disable-model-invocation: true
---

# /pr-draft

Follow root `AGENTS.md` and `.github/pull_request_template.md`.

1. Confirm you are not on `develop` / `main` / `legacy`.
2. Run `scripts/ci-fast.ps1` (or the narrowest validation for changed paths) before push when practical.
3. Push with `git push -u origin HEAD` (never force-push protected refs).
4. If no PR exists: `gh pr create --draft --base develop` with a body matching the PR template.
5. Soft cap of 5 development PRs: if opening would overflow, document a concrete reason in the PR body (rule 13).
6. Do **not** mark Ready, apply `stage:live-test`, enable squash auto-merge, or request Copilot while Draft.
7. Return the PR URL.
