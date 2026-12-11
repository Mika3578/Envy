---
name: authorship-check
description: >-
  Runs Envy authorship hygiene (check-agent-attribution.py) on the branch
  range versus origin/develop. Use for /authorship-check, PR polish, or
  clearing Cursor Agent Co-authored-by WARN findings.
disable-model-invocation: true
---

# /authorship-check

```bash
python .github/scripts/check-agent-attribution.py --from "$(git rev-parse origin/develop)" --to "$(git rev-parse HEAD)"
```

Report FAIL / WARN / PASS. Do not add AI `Co-authored-by` or `Generated with` trailers. Prefer human GitHub noreply as commit author. Never rewrite published `develop`/`main`.
