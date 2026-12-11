# Merge train for develop

Status: current
Last updated: 2026-12-10
Scope: merging Ready PRs into `develop` one at a time with `merge-train.py`
Source of truth: `.github/scripts/merge-train.py`, `AGENTS.md` (*Ask first*,
*Pull requests*) and the live Protect develop ruleset

`.github/scripts/merge-train.py` merges Ready pull requests into `develop` one
at a time. It checks every gate on the PR head before each squash merge. It
supports the maintainer's merge decision and does not replace it: the
maintainer starts each train. An agent such as Cursor runs it only when the
maintainer asked in the current session.

## Why a script and not a GitHub merge queue

- `Mika3578/Envy` is a public repository owned by a personal account. GitHub
  offers merge queues only to organization-owned public repositories and to
  Enterprise Cloud organizations, so a queue is not available here.
- `Protect develop` requires branches to be up to date. Every merge therefore
  makes the other PRs stale: each one is updated, rebuilt and checked again
  before it merges. That is serial by design.
- Branch updates and merges made with a workflow's `GITHUB_TOKEN` do not start
  new workflow runs, so the train cannot run in GitHub Actions with that token.
  It runs locally with the maintainer's `gh` login.
- The squash message is the PR's curated **Squash Commit Summary**, which the
  script passes explicitly. Auto-merge cannot do that and stays off.

## Gates checked for each PR

| Gate | Source |
| --- | --- |
| Open, not Draft, base `develop`, head in this repository | PR |
| Tier: L, M or H; governance paths (tier G) are skipped for a manual merge | `classify-changes.sh` `risk_level` plus the governance list in the script |
| Squash Commit Summary filled (issue reference, 1 to 5 bullets) | PR body |
| Runtime attestation for the current diff (tiers M and H) | trusted PR comment, see below |
| No unresolved review thread | GraphQL `reviewThreads` |
| Up to date with `develop`, otherwise update the branch and re-check everything | compare API, `update-branch` |
| Every required context of the live `develop` rules succeeded on the head, from the app the rule pins (`integration_id`); a same-named run from another app or a commit status does not count | branch rules API, check runs, statuses |
| Build x64/Win32 Release ran on a Windows runner (never a Draft deferral) | Actions job labels |
| No failing non-required check; `mergeable_state` not blocked or dirty | check runs, PR |
| After the merge, every push workflow on the new `develop` commit succeeded | workflow runs |

The train stops at the first PR that does not pass. It never skips a failing
PR to reach the next one. A governance PR in the order is reported as `SKIP`
and left for the maintainer.

## Runtime attestation

Tier M and H changes need a runtime result for the diff that is merged. After
the runtime test of a PR (usually under `stage:live-test`), post the result:

```bash
python3 .github/scripts/merge-train.py attest --pr 639 --result validated --evidence "x64 Release artifact of <sha>: G2 hub session 30 min, QRP tables exchanged, no hang" --execute
```

Other values for `--result`:
- `not-needed`: test-only or mechanical changes, with a reason in `--evidence`.
- `failed`: revokes an earlier `validated` for the same diff.

Without `--execute` the command prints the comment instead of posting it.

### What needs a runtime test

A runtime test is asked for only where automated evidence cannot show the
behaviour. A green build is never functional evidence: the PR needs a test
that exercises the change. The class comes from the diff (tier from
`classify-changes.sh`, scope from the PR title):

| Class | Automated evidence on the head | Manual runtime test |
| --- | --- | --- |
| Docs (tier L) | PR policy, Markdown links | never |
| Tooling: scripts, workflows, agent config (tier G or L) | script self-tests, actionlint, Script lint | never; governance diffs get the maintainer's review instead |
| Deterministic fix: parser, state, arithmetic (tier M) | a regression test in EnvyTests or `tools/interop` that fails without the fix, x64 and Win32 | not needed when that test exists: attest `not-needed` and name the test |
| UI: dialogs, menus, layout, translations | builds, EnvyTests for any logic moved out of the UI | targeted check of the changed window |
| Protocol: wire format, handshake, routing, transfer (tier H) | parser and malformed-input tests, `tools/interop` scenarios, reference comparison (`envy-protocol-change`) | required until an interop bench covers the scenario |
| Security: input limits, crypto, update or remote paths | negative tests, CodeQL and Sonar on the head | required when the change is visible at runtime; otherwise `not-needed` with the negative tests named |
| Storage, settings, installer, migration | persistence or migration tests; installer and portable packages built | required for installer and data-migration changes |

The attestation evidence names the artifact SHA or CI run it used, so a
reviewer can trace it; any change to the PR's own diff voids it (patch-id).

The comment carries a hidden marker and a line `Runtime-validated: <patch-id>`.
The patch-id is `git patch-id --verbatim` (Git 2.40+) of the PR's own diff
(merge-base to head); `--verbatim` keeps whitespace, so a change inside a string
literal voids it. The script reads the diff with `git diff-tree --text`, so the
ID depends neither on local diff settings nor on local Git attributes (`binary`,
`-diff`, a diff driver), and equals that of a default `git diff --text`. Get it
with `python3 .github/scripts/merge-train.py patch-id --pr <N>` rather than by hand:
- merging `develop` into the branch keeps it, unless `develop` changed lines
  next to the PR's hunks. This lets the train update a branch without a new
  attestation; it does not replace the reassessment after a base update in
  [agents-and-automation.md](agents-and-automation.md): run the train only on
  PRs whose evidence still holds on current `develop`, and attest again when
  `develop` changed code the PR's runtime test exercised;
- any change to the PR's own content produces a new patch-id, and the
  attestation must be posted again. One exception: a patch-id ignores line
  numbers, so a hunk moved to another place with the same context lines keeps
  it. Re-read the diff before merging when a branch was rewritten after its
  attestation.

Only comments by trusted authors count: the repository owner by default, or
`--trusted` / `MERGE_TRAIN_TRUSTED`.

`attest --execute` also restarts the latest `Merge gate` run of the head, so
the check turns green without a new push.

## Merge gate workflow and the ruleset

`.github/workflows/merge-gate.yml` runs the same attestation check on every
pull request to `develop`, as a job named `Merge gate`:
- it passes for Draft PRs and for tiers L and G;
- it fails for tier M/H PRs without a valid attestation.

It uses a read-only token. It becomes a hard gate only once the maintainer
adds it to the required contexts. This is a ruleset change, which agents do
not make:

```bash
gh api repos/Mika3578/Envy/rulesets/16457466 > ruleset-before.json
```

```bash
jq '{name, target, enforcement, conditions, bypass_actors, rules: (.rules | map(if .type == "required_status_checks" then .parameters.required_status_checks += [{"context": "Merge gate", "integration_id": 15368}] else . end))}' ruleset-before.json > ruleset-after.json
```

```bash
gh api -X PUT repos/Mika3578/Envy/rulesets/16457466 --input ruleset-after.json
```

Then add `Merge gate` to the required checks in `AGENTS.md` and to
`.github/rulesets/protect-develop.desired.json` in one PR. Otherwise
`check-agent-config.py` reports the drift.

Before adding the required context, let the workflow run on the open PRs once.
Tier M/H PRs will show a failing `Merge gate` until they are attested.

## Running the train

Prerequisites:
- a clone of the repository; the script fetches from `origin` when it points
  to `Mika3578/Envy`, otherwise from the public URL;
- `gh` logged in as the maintainer, with GraphQL available, which it is
  outside cloud agent sessions;
- Python 3 (tested with 3.13), `git` and `bash`. On Windows the script runs the
  bash of Git for Windows, found next to `git`, never the WSL launcher in
  `System32`.

```bash
python3 .github/scripts/merge-train.py plan --order 639,564,548,569,510
```

The command comes first, before any option (`--trusted` goes after it): the
agents' permission rules match `merge-train.py run` and `merge-train.py attest`,
so the script refuses an option or `--` placed before the command.

`plan` is read-only: one line per PR with `MERGE`, `UPDATE`, `WAIT`, `SKIP` or
`BLOCK` and the reasons.

```bash
python3 .github/scripts/merge-train.py run --order 639,564,548,569,510 --max 1 --execute
```

`run` merges up to `--max` PRs (default 1). For each PR it updates a stale
branch, waits for the checks (`--timeout`, 90 min by default) and
squash-merges with the PR title and the Squash Commit Summary. It pins the
merge to the verified head SHA, so a push that arrives in between makes GitHub
refuse the merge. It then waits for `develop` CI on the merge commit
(`--develop-timeout`, 120 min by default) before the next PR. Without
`--execute` it only reports.

When the train stops, fix the cause on the PR branch through the normal
workflow, or escalate. Never work around a gate. Run the train again
afterwards with only the PRs that have not merged yet: a merged PR left in
`--order` is closed, so the train stops on it. Every run re-checks every gate.

## Asking Cursor to run it

```text
Run the Envy merge train. Follow AGENTS.md and docs/10_dev/merge-train.md.
1. Run `python3 .github/scripts/merge-train.py plan --order <list>` and show me the result.
2. For each tier M/H PR that is BLOCKED only for a missing runtime attestation,
   do not attest unless I give you the runtime result in this session.
3. When I confirm, run the same order with `run --max <n> --execute`.
4. If the train stops, report the PR, the gate and the evidence. Fix CI
   failures on the PR branch per envy-pr-workflow, never by changing a gate.
   Escalate with a PR comment (and the needs-human label once it exists)
   when the same failure repeats.
Never merge outside the script, never pass --admin, never edit rulesets.
```

## Advisory gate and activation

The `merge-gate.yml` workflow is **advisory**: it is not a required Protect develop
context. The maintainer starts `merge-train.py run --execute` by hand; agents must
not enable automatic merge. Use `plan` / `ready` for readiness checks without merging.

Attestations must name the tested head SHA, an evidence kind (`human` or
`automated`), provenance for `validated` results, and a non-empty evidence line.
Missing, stale, head-mismatched, or incomplete comments are rejected.

Risk classification uses `.github/scripts/classify-changes.sh`. Protocol and
packet HIGH paths land with #651; until that merges, the train uses the classifier
present on the tree.

## Relation to the quality-gate prototype (#672)

`tools/quality-gate/` aggregates SHA-exact check conclusions as an advisory
prototype. The merge train owns patch-id runtime attestations and maintainer-started
squash merges. Do not run both as competing required verdicts. Canonical roles:

| Mechanism | Owns | Required today |
| --- | --- | --- |
| `classify-changes.sh` (#651) | advisory `risk_level` from paths | no |
| Required status checks | Protect develop contexts | yes |
| Merge gate / merge train | patch-id attestation + readiness | no (advisory / manual) |
| `tools/quality-gate` (#672) | SHA-exact aggregate of selected checks | no (prototype) |

