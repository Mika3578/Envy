---
name: review-digest
description: >-
  Treats open Envy PR review threads and prints the review digest before any
  Copilot request. Use for /review-digest, clearing review comments, or
  merge-gate thread hygiene.
disable-model-invocation: true
---

# /review-digest

1. Print the digest: `python .github/scripts/review-digest.py --pr <N> --print`.
2. For each untreated thread: fix in code (one coherent batch) or reply with a technical justification.
3. Resolve on GitHub only after treatment.
4. Do **not** request Copilot while Draft, while threads remain open, or between partial fix batches.
5. When Ready, required checks green, mergeable, threads treated: request **one** Copilot review with `gh pr edit <N> --add-reviewer copilot-pull-request-reviewer`.
