# Repository Labels

Automation-relevant labels and their consumers (verified 2026-11-26).
The full live inventory (including issue-triage and contribution labels) is
declared in `.github/settings.yml` (`labels:`), which mirrors the Labels API
so a Probot Settings apply is a no-op. Do not add labels here that settings
does not declare and no automation consumes.

## Automation consumers

| Label(s) | Consumer |
| --- | --- |
| `build`, `ci`, `core`, `bittorrent`, `plugins`, `installer`, `translations`, `skins`, `third-party`, `documentation`, `dependencies` | `.github/labeler.yml` (changed-file detection on PRs) |
| `npm`, `vcpkg`, `github-actions` (plus `dependencies`) | `.github/dependabot.yml` (ecosystem update PRs) |
| `stage:live-test` | `.github/scripts/pr-phase.py` and `.github/workflows/build.yml` — switches a PR from the cheap Draft lane onto full x64 + Win32 Release builds and EnvyTests |
| `priority: P0` / `P1` / `P2` | Manual triage (P0 blocks Preview 1 / security / crash; P1 important soon after; P2 later) |
| `stale` | `.github/workflows/stale.yml` |
| `renovate`, `codex`, `Amazon Q development agent` | Legacy / bot-applied markers; keep for historical filtering |

Also declared in `.github/settings.yml` (manual / issue triage; not
labeler-applied): `bug`, `enhancement`, `question`, `duplicate`, `invalid`,
`wontfix`, `triage`, `area: build`, `area: ci/cd`, `javascript`, `major`,
`good first issue`, `help wanted`.

## PR lifecycle: `stage:live-test`

Maintainer-only. Agents must not apply it (PR workflow in `AGENTS.md`);
it is the switch the maintainer uses to run real Windows validation on a
stabilized PR before marking it Ready.

## Live taxonomy families (verified 2026-12-17 via Labels API)

In addition to the automation consumers above, the live repository currently
exposes issue-triage families such as:

- `area:*` — e.g. `api`, `architecture`, `build`, `ci/cd`, `crash`, `diagnostics`,
  `docs`, `library`, `network`, `portability`, `privacy`, `process`, `release`,
  `search`, `settings`, `tests`, `transfers`, `ui`
- `protocol:*` — `adc`, `ed2k`, `gnutella`, `kad`, `nmdc`
- `status: triage-open` / `triage-in-progress` / `triage-already-fixed`
- `type:*` — `performance`, `security`, `task`
- `os:*` — `windows`, `win32`, `x64`, `arm64`, `linux`, `macos`

Full documentation / settings reconciliation is owned by open Drafts
[#708](https://github.com/Mika3578/Envy/pull/708) and
[#723](https://github.com/Mika3578/Envy/pull/723). Prefer those PRs over
adding parallel label docs. Agents generate a four-group backlog report with
`scripts/triage-report.ps1` → `.local/scratchpad/triage_report.md` (gitignored);
never close issues without maintainer confirmation.

## Not currently defined

The following labels were previously recommended but do not exist in the
repository and no automation reads them: `risk: low|medium|high`,
`needs: local-vs-build`, `blocked: toolchain`, `area: ci`, `area: protocols`,
`area: security`, `work-in-progress`, `blocked`,
`ready-for-review`, `needs-triage`, `breaking-change`.
(`area: docs` now exists live as `area: docs`.) If a missing label is needed,
add it to `.github/settings.yml` first (with a color and description), then
reference it here.
