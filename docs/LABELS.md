# Repository Labels

Automation-relevant labels and their consumers (verified 2026-12-09).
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

## PR lifecycle: `stage:live-test` and `needs-human`

Labels route work; they never replace a required check, the `Merge gate`
attestation or the ruleset.

| Label | Add when | Remove when |
| --- | --- | --- |
| `stage:live-test` | a non-governance PR is Ready, every technical item is verified on the head, and its class needs a manual runtime test (`docs/10_dev/merge-train.md`, *What needs a runtime test*); the maintainer may also add it to a Draft to run full Windows validation early | the PR is merged or closed, a `Runtime-validated` or `Runtime-not-needed` attestation covers the current diff, or the class does not need a runtime test (docs, tooling, governance) |
| `needs-human` | an agent stops and escalates (`AGENTS.md`, *Pull requests*), with a comment saying what is needed | the maintainer answered and the agent resumed |

While a PR carries `stage:live-test`, every push to it runs the full x64 and
Win32 Release builds and EnvyTests, also as a Draft: keep it off PRs that
only change docs, tooling or governance paths.

`stage:live-tested` and `stage:merge-ready` are not used: the trusted
attestation comment (`merge-train.py attest`, checked by `Merge gate`) is
the durable record of a runtime test for one diff, and `merge-train.py plan`
reports `MERGE` only when every gate holds on the head. A label would not be
voided when the diff changes and would duplicate both.

## Not currently defined

The following labels were previously recommended but do not exist in the
repository and no automation reads them: `risk: low|medium|high`,
`needs: local-vs-build`, `blocked: toolchain`, `area: ci`, `area: protocols`,
`area: security`, `area: docs`, `work-in-progress`, `blocked`,
`ready-for-review`, `needs-triage`, `breaking-change`. If one is needed,
add it to `.github/settings.yml` first (with a color and description), then
reference it here.
