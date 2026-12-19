# Envy Documentation

**Quick links:** [Cursor Index](CURSOR_INDEX.md) · [Status](../10_dev/status.md) · [Roadmap](../10_dev/roadmap.md) · [References](../30_protocols/REFERENCE_IMPLEMENTATIONS.md) · [Build](../10_dev/build.md)

## Start here
| Doc | Purpose |
|-----|---------|
| [CURSOR_INDEX](CURSOR_INDEX.md) | Quick entry points for development |
| [DEVELOPMENT_PLAN](../DEVELOPMENT_PLAN.md) | Strategic roadmap (canonical) |
| [DECISIONS](../DECISIONS.md) | ADR-lite decisions |
| [STYLE_GUIDE](STYLE_GUIDE.md) | Writing and formatting |

## Map

| Section | Location | Notes |
|---------|----------|-------|
| **User** | `docs/50_user/` | Guide, installation, configuration, [crash reports](../50_user/crash-reports.md), [transfer settings](../50_user/transfer-settings.md), [settings reference](../50_user/reference/COMPLETE_SETTINGS_REFERENCE.md) |
| **Developer** | `docs/10_dev/` | Build, guide, standards, contributing, status, roadmap, [crash reporting](../10_dev/crash-reporting.md) |
| **Architecture** | [architecture](../20_arch/architecture.md) · [PORTABILITY_PLAN](../20_arch/PORTABILITY_PLAN.md) · [UI modernization](../20_arch/UI_MODERNIZATION.md) · [remote API](../20_arch/remote-api.md) | System design, portability, MFC UI plan, automation API |
| **Protocols** | `docs/30_protocols/` | ED2K, Kad, BitTorrent, [bootstrap sources](../30_protocols/bootstrap-sources.md), [reference implementations](../30_protocols/REFERENCE_IMPLEMENTATIONS.md) |
| **Quality** | `docs/40_quality/` | Analysis, performance, security, testing |

## Removed redirect files

The one-line "moved" files `docs/ROADMAP.md`, `docs/STATUS.md`,
`docs/CONTRIBUTING.md`, `docs/KAD2_COMPATIBILITY_REPORT.md`,
`docs/00_index/DECISIONS.md`, `.github/ROADMAP.md`,
`.github/MODERN_CPP_GUIDE.md` and `.github/UPGRADE_SUMMARY.md` were removed on
2026-12-15. Use [`10_dev/roadmap.md`](../10_dev/roadmap.md),
[`10_dev/status.md`](../10_dev/status.md),
[`.github/CONTRIBUTING.md`](../../.github/CONTRIBUTING.md),
[`30_protocols/kad/kad2-compatibility-report.md`](../30_protocols/kad/kad2-compatibility-report.md),
[`DECISIONS.md`](../DECISIONS.md),
[`10_dev/modern-cpp-guide.md`](../10_dev/modern-cpp-guide.md) and
[`10_dev/archive/`](../10_dev/archive/) instead.

## Historical archives

| Archive | Notes |
|---------|-------|
| [`10_dev/archive/roadmap-product-2024-2025.md`](../10_dev/archive/roadmap-product-2024-2025.md) | 2024–2025 product roadmap sketch; IPv6 claims superseded by status matrix |
| [`10_dev/archive/upgrade-summary-2024-11.md`](../10_dev/archive/upgrade-summary-2024-11.md) | November 2024 modernization snapshot |

## Maintenance
- One doc = one responsibility; avoid overlaps.
- Link new docs from this README and from the relevant section (e.g. protocol README).
- Keep ad‑hoc investigations under `docs/40_quality/analysis/` or `docs/99_wip/`.
- Keep historical snapshots under `docs/**/archive/`; do not present them as current status.
