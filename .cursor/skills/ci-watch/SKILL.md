---
name: ci-watch
description: >-
  Watches required GitHub Checks for the open Envy PR without shell sleep
  loops. Use when waiting on CI, /ci-watch, or after a push to a PR branch.
disable-model-invocation: true
---

# /ci-watch

1. Resolve the PR number (`gh pr view --json number -q .number`).
2. Attach immediately:

```bash
gh pr checks <PR> --repo Mika3578/Envy --required --watch --fail-fast --interval 5
```

3. On failure: identify the failed run from `gh pr checks`, then `gh run view <RUN_ID> --log-failed`.
4. Summarize the first actionable root cause; do not request Copilot while Draft or while threads are untreated.
