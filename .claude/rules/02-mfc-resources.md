---
paths:
  - "**/*.rc"
  - "**/*.rc2"
  - "**/Resource.h"
  - "**/resource.h"
---

<!-- Generated from `.cursor/rules/02-mfc-resources.mdc` by .github/scripts/check-agent-config.py --write; edit the source. -->

# MFC resources: de-duplication gate (Envy)

Before adding a dialog, control, menu, toolbar, accelerator, icon or string:

- Search existing resources by ID, symbolic name and caption text, and code
  usage (`IDD_*`, `ID_*`, `GetDlgItem`, `DDX_*`, message-map IDs).
- Prefer reusing or extending an existing resource.
- If a new one is unavoidable, state in the PR: what was searched, the new
  ID and why it cannot collide, and where it is used.
- Preserve the `.rc` file encoding exactly.
