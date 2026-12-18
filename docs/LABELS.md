# Repository Labels

Declarative source of truth: `.github/labels.yml`.
The live subset is mirrored in `.github/settings.yml` so a Probot Settings
apply updates metadata without inventing undeclared deletions.

This document describes the taxonomy, automation consumers, and migration
safeguards. It does not by itself create or delete GitHub labels.

## Families

| Family | Meaning | Notes |
| --- | --- | --- |
| Type / GitHub defaults | Main nature of the item | Prefer existing unprefixed names: `bug`, `enhancement`, `documentation`, `question`. Prefixed extras: `type: performance`, `type: security`, `type: task`. |
| `priority:` | Severity and timing | One definitive priority. Never auto-degraded. P0–P2 are live; P3–P5 are proposed until Phase E. |
| `area:` | Subsystem | Multi-select when evidence supports it. |
| `protocol:` / `bittorrent` | Protocol context | Multi-select. A shared network-component change must not receive every protocol label. `protocol: adc` is discussion/compatibility context, not a supported hub session. |
| `os:` | Platform context | Only when the report is platform-specific. `os: arm64` is planned/unsupported. |
| `status: triage-*` | Snapshot triage state | Keep until a Project status field replaces them. A Draft PR is ownership, not completion. |
| Path / dependency labels | Exact automation names | `build`, `ci`, `core`, `plugins`, `installer`, `translations`, `skins`, `third-party`, `dependencies`, `npm`, `vcpkg`, `github-actions`, … |
| `stage:live-test` | Maintainer Windows validation switch | Exact name preserved. Not replaced by `needs:*` testing labels in this change. |
| Resolution / community | GitHub defaults | `duplicate`, `invalid`, `wontfix`, `good first issue`, `help wanted`, `stale`, `triage`. |

## Priority meanings

- `priority: P0` — Critical security, crash, corruption, or a real release blocker.
- `priority: P1` — High impact or correctness after P0.
- `priority: P2` — Important planned work.
- `priority: P3` — Useful, not urgent (proposed).
- `priority: P4` — Backlog (proposed).
- `priority: P5` — Speculative or experimental (proposed).

Roadmap phase language in `docs/10_dev/roadmap.md` is not the same scale as
issue priority. Actual severity beats habitual component category. Agents may
propose an argued priority; automation must not invent critical priority from a
user claim alone.

## Automation consumers

| Label(s) | Consumer |
| --- | --- |
| Path labels in `.github/labeler.yml` | `.github/workflows/labeler.yml` (`actions/labeler`, `pull_request_target`) |
| Issue form + title/body signals | `.github/workflows/label-issues.yml` (additive only) |
| `npm`, `vcpkg`, `github-actions`, `dependencies` | `.github/dependabot.yml` |
| `stage:live-test` | `.github/scripts/pr-phase.py` and `.github/workflows/build.yml` |
| `stale` | `.github/workflows/stale.yml` (marks inactivity; does not close on age) |
| `encoding-migration` | `.github/scripts/check_source_encoding_lib.py` (proposed until created) |
| Config validation / dry-run sync | `.github/workflows/label-validation.yml`, `.github/workflows/label-sync.yml` |

`sync-labels: true` on the PR labeler applies only to names listed in
`.github/labeler.yml`. Priority, `stage:live-test`, triage status, and bot
markers are not labeler-managed and are not removed by that sync.

## Creating and migrating labels

1. Search workflows, templates, scripts, docs, Dependabot, labeler, and bots for exact names.
2. Prefer an existing label over a synonym. Do not add a label only because another project has it.
3. Update `.github/labels.yml`, `.github/settings.yml` (live subset), and this document together.
4. Validate with `python3 .github/scripts/validate_labels.py` and
   `python3 .github/scripts/labels_automation.selftest.py`.
5. Remote create/update is Phase E: fetch a remote inventory, then apply with
   explicit maintainer authorization (or use the `Label sync` workflow with
   `authorize_remote_mutations=true`):
   `gh api --paginate repos/OWNER/REPO/labels > remote-labels.json`
   `python3 .github/scripts/sync_labels.py --remote-json remote-labels.json --apply --i-authorize-remote-mutations`
   Never auto-delete undeclared remote labels.

6. Roll back by restoring definitions from the saved inventory under the audit
   evidence folder and replaying associations if a migration changed membership.

## `stage:live-test` and proposed `needs:*` testing labels

`stage:live-test` remains the maintainer-only switch for full Windows validation.
Candidate replacements such as `needs: automated-testing` or
`needs: interoperability-testing` were evaluated and **not** created in this
change: usefulness is not yet demonstrated, and inventing them would duplicate
the existing lifecycle switch. Compile success and green CI are not proof of
runtime behavior or interoperability.

## Proposed labels (not live until Phase E)

`priority: P3`, `priority: P4`, `priority: P5`, `encoding-migration`,
`needs-human`, `pinned`.
