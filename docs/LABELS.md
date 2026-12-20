# Repository Labels

This document records the proposed GitHub label policy and the audit findings from 2026-12-15. This documentation-only change does not update .github/settings.yml or live GitHub labels. The current settings file declares 35 labels while GitHub returned 69. A proposed configuration update remains a separate follow-up.

## Categories and assignment

| Family | Meaning | Palette |
|---|---|---|
| type labels and retained GitHub defaults | Main nature of the issue. Prefer one type when evidence supports it. | C5DEF5 |
| priority | Severity and timing, independent of component or protocol. Use one only when determined. | P0 B60205; P1 D93F0B; P2 FBCA04; P3 0E8A16; P4 1D76DB; P5 CFD3D7 |
| area | Envy subsystem or cross-cutting component. Several areas may apply. | 1D76DB |
| protocol | Network or protocol context. Several may apply when the issue crosses networks. A label does not declare support. | 5319E7 |
| status | Manual triage/work state. Keep at most one current triage status; these labels do not block merges. | 0E8A16 |
| os | Operating system context only. | BFDADC |
| external dependency and agent labels | Exact names consumed by Dependabot or integrations. Preserve exact names until their consumer is verified. | dependencies D4C5A9; agent D4C5F9 |
| resolution and stale | GitHub default resolution labels or stale workflow state. | CFD3D7 |

GitHub defaults remain unprefixed for contributor familiarity and compatibility: bug, enhancement, documentation, question, duplicate, invalid, wontfix, good first issue, and help wanted. Do not bulk-rename or reclassify their history. Existing prefixed types are performance, security, and task; the proposal does not add speculative types.

Area and protocol labels are multi-select dimensions. Aim for three to five useful labels per issue when evidence permits, without making this a hard limit. Leave an item partially classified when its scope is unclear.

## Priority definitions

- priority: P0 — Critical security, crash, corruption, or blocking CI issue.
- priority: P1 — Major regression, interoperability, or protocol correctness.
- priority: P2 — Reliability, testing, architecture, or blocking technical debt.
- priority: P3 — Connectivity, IPv6, NAT, or performance improvements.
- priority: P4 — Product features, API, WebUI, or user experience.
- priority: P5 — Exploratory work or potential protocol proposals.

Actual severity takes precedence over technical area. Security work is not automatically P0, and UI work is not automatically P4. Do not automatically rewrite existing priorities: live P0-P2 labels have historical associations, and active items need evidence-based reassessment before reclassification. Labels do not replace branch protections or required checks.

## Automation and exact-name compatibility

- stage:live-test is maintainer-only. It switches Draft PRs to full Windows validation through .github/scripts/pr-phase.py and .github/workflows/build.yml. Keep its exact spelling and meaning.
- build, ci, core, bittorrent, plugins, installer, documentation, translations, skins, and third-party are applied by .github/labeler.yml and actions/labeler. Keep their names until a coordinated labeler migration is reviewed.
- Dependabot applies dependencies plus exact vcpkg, npm, or github-actions labels. Do not rename those independently.
- The stale workflow uses stale. Its current exemptions name pinned, plain security, and roadmap, absent from the 2026-12-15 live label snapshot. Review those references separately; type: security is not an alias for security.
- The live inventory includes markers such as Amazon Q development agent, codex, and renovate. Check the corresponding integration before deprecating them. Zero current associations alone is not deletion evidence.
- protocol: adc is for ADC discussion/compatibility context; Envy does not implement an ADC hub session. os: arm64 refers to a planned, currently unsupported target and is not a support commitment. Legacy os: x64 and os: win32 need item-by-item semantic review; Win32 may refer to an API or build target.

## Colors and accessibility

Colors group related labels, but names and descriptions carry meaning independently of color. Retain the requested family palette and documented exceptions: bug D73A4A, regression E99695, security B60205, feature A2EEEF, documentation 0075CA, research D4C5F9, question D876E3, status in-progress 0075CA, status experimental D4C5F9, status stale CFD3D7, good first issue 7057FF, and help wanted 008672. stage:live-test keeps its existing bright green so maintainers can spot this operational switch. Use readable foreground contrast and inspect labels in GitHub light and dark themes before applying. Theme rendering was not visually tested in this audit.

## Creating and migrating labels

1. Search workflows, templates, scripts, docs, Dependabot, labeler, issue/PR references, and accessible project/bot settings for exact names and variants.
2. Confirm one distinct user-facing or automation purpose; prefer a current label over a synonym. Do not add a label only because another project has it.
3. Update .github/settings.yml and this document in the same reviewed change. Add descriptions and a family color. If a workflow consumes the label, update and validate that workflow in the same change.
4. Validate unique names, six-digit colors, non-empty descriptions (maximum 100 characters), and all exact automation references. Default to read-only audit/dry-run. No configuration change should synchronize remote labels automatically.
5. For a live migration, capture label IDs/definitions and issue/PR associations first. For a rename, preserve the label ID and verify associations. For a merge, add the target to every open and closed historical issue/PR, verify counts, then seek separate authorization before retiring the source label.
6. Roll back by restoring names, colors, and descriptions from the snapshot, replaying saved associations, and reverting coordinated automation edits.

Do not delete an unused label automatically. Deprecate it first, keep history, check external integrations, and seek explicit authorization before remote removal. Do not introduce needs: or blocked: labels without a demonstrated recurring workflow. A blocked label describes a real condition and never changes merge requirements.

## Synchronization status

The current live inventory snapshot has 69 labels. This branch changes documentation only; .github/settings.yml remains unchanged and still declares 35. No labels have been created, renamed, recolored, reclassified, merged, or deleted on GitHub. A versioned settings update and any Phase C migration require separate review and explicit maintainer authorization.
