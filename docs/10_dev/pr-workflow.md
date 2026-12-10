# Pull request workflow and CI governance

Status: current
Last updated: 2026-12-10
Scope: how a PR reaches `develop`, who does what, what the merge gate checks
Source of truth: `AGENTS.md` (*Pull requests*) and the live Protect develop
ruleset (`gh api repos/Mika3578/Envy/rules/branches/develop`)

Agent procedures: `.agents/skills/envy-pr-workflow/SKILL.md` (lifecycle,
size and splitting, description, hand-off, Squash Commit Summary) and
`.agents/skills/envy-review-requests/SKILL.md` (AI reviews, threads).
`.github/scripts/audit-ruleset.py` reports drift between the live ruleset and
the committed target `.github/rulesets/protect-develop.desired.json` without
applying anything. The maintainer can merge several Ready PRs in order with
the merge train (`docs/10_dev/merge-train.md`).

## Small PRs and useful descriptions

One concern per PR, small enough to review in one sitting and revert alone
(`AGENTS.md`, *Pull requests*). Small PRs get faster, deeper reviews and
merge with fewer conflicts; a reviewer may ask for a split on size alone.
The working guide follows Google's engineering practices: about 100 changed
lines is usual, 1,000 is too many, and file count matters as much as lines.
The **PR policy** check prints an advisory notice above 25 files or 400
changed lines a reviewer reads (deletions and generated copies excluded); it
never fails a PR.

The description is the permanent record: why the change is needed, what it
does and what was rejected, how it was verified (commands, results, what did
not run), the risk, and a reviewer guide (where to start, what to skim, what
feedback is wanted). It must stand alone: copy essential context instead of
linking to a conversation. The procedure, splitting order and description
checklist are in `envy-pr-workflow` (*Size and splitting*, *Writing the
description*); the template prompts for each part.

References: Google engineering practices,
[Small CLs](https://google.github.io/eng-practices/review/developer/small-cls.html)
and [CL descriptions](https://google.github.io/eng-practices/review/developer/cl-descriptions.html);
GitHub Docs,
[Helping others review your changes](https://docs.github.com/en/pull-requests/concepts/helping-others-review-your-changes).

## Who does what

| Step | Agent | Maintainer |
| --- | --- | --- |
| Branch, Draft PR, fixes, CI, review requests, thread replies | yes | when working on it |
| Mark Ready, non-governance PR | yes, once every technical item is verified on the head | yes |
| Mark Ready, governance PR | no | yes |
| `stage:live-test` | adds it when product code needs a runtime test | runs the runtime test |
| Approve | never | yes, or an allowed reviewer (below) |
| Squash merge | only when the maintainer explicitly asks in the session (`merge-train.py`). `run --execute` does not ask; the agent tool's permission rules do (Claude Code and Codex prompt, Cursor denies) | yes, with the Squash Commit Summary |

Draft PRs run the deterministic checks; their Build x64/Win32 results are
Ubuntu deferrals, not builds. Ready or `stage:live-test` runs real Release
x64 and Win32 builds with EnvyTests. A push after Ready requires reassessing
the runtime evidence.

## Merge gate

Protect develop requires a pull request, resolved conversations, strictly
current required checks, linear squash-only history, CodeQL and Gitleaks
code-scanning thresholds, GitHub Code Quality, and no bypass actors. The
required status contexts are listed once, in `AGENTS.md`;
`.github/scripts/check-agent-config.py` fails when that list drifts from the
committed ruleset. Code scanning and Code Quality are separate native rules,
not replacements for those contexts.

### Who approves

The committed target requires one `APPROVED` review from someone other than
the PR author; live drift is tracked in
`docs/00_index/KNOWN_INCONSISTENCIES.md`. GitHub never counts an author's own
approval, and agents open PRs under the maintainer's account, so in this
solo-maintainer repository (D-028):

| PR opened by | Counted approval | Human gate |
| --- | --- | --- |
| The maintainer, or an agent on the maintainer's account | Sourcery (`sourcery-ai[bot]`, automatic on each push), or GitHub Copilot Code Review when its approvals are on and its path allowlist covers the diff | The maintainer reviews the final diff and squash-merges |
| Dependabot, Renovate or another contributor | The maintainer (or Sourcery or Copilot) | The maintainer reviews and squash-merges |

GitHub cannot require a different approver per path, so a governance PR
(`AGENTS.md`, *Governance paths*) counts Sourcery's approval like any other.
Its human gate is the maintainer's review of the final diff, Ready and squash
merge, which no agent may do. AI reviewers that read this repository's rules
(Copilot, CodeRabbit, Codex) never approve governance paths, and Copilot's
allowlist leaves them out. A COMMENTED review, an approval assessment, a
quota error or silence is never an approval. Never manufacture one: no
Actions or rule-based approvals, and no bot the author can trigger to approve
(`@coderabbitai approve`, PR-Agent `/review` with auto-approval).

## Repository policy checks

Deterministic checks run before any AI review, so reviewers and bots spend
their attention on design and correctness, not on rules a script can check.

| Check | Workflow | Fails when |
| --- | --- | --- |
| PR policy | `repo-policy.yml` | the title is not `type(scope): summary`; the **Squash Commit Summary** is missing, still the template, or longer than five bullets; a path in `DOC_RULES` changed without one of its docs; a feat, fix, perf, security or hotfix product change has no `changelog.d/` fragment; a fragment is misnamed; `CHANGELOG.md` entries change outside a release PR. Warns only: more than 25 files or 400 changed lines to review |
| Markdown links | `repo-policy.yml` | a relative link or `#anchor` in a tracked `.md` file names nothing (offline, GitHub slug rules) |
| actionlint | `repo-policy.yml` | a workflow has a syntax, expression or shellcheck error (checksum-pinned release binaries), or its top-level token `permissions` are missing or grant a write scope instead of granting it to the job that needs it (`check-workflow-permissions.py`, OpenSSF Scorecard *Token-Permissions*) |
| Script lint | `repo-policy.yml` | `ruff check` (`ruff.toml`: errors, bug patterns, shell and eval injection, weak hashes, unsafe YAML) finds a first-party Python problem, or `shellcheck` flags a tracked `.sh` script; tool pins live in `.github/scripts/install-lint-tools.sh` and `.github/lint.requirements.txt` |
| Governance drift | `governance-drift.yml`, weekly | the agent files, the documented required checks, the live ruleset or the docs map drift; it opens or updates one issue and closes it once a run is clean |

Locally, `bash .github/scripts/run-local-checks.sh --title "<title>"
--body-file <body.md>` runs the checks that match the diff, plus encoding,
attribution, format and the script self-tests, and lists each as PASS, FAIL or
SKIP (`--plan` lists them without running). `install-lint-tools.sh <dir>`
installs the pinned actionlint, shellcheck and ruff it needs.

A deliberate exception to the docs or changelog rule is one line in the PR
body with its reason, visible to every reviewer: `Docs: none - <reason>` or
`Changelog: none - <reason>`. The rules live in
`.github/scripts/check-pr-policy.py` (`DOC_RULES`); `--self-check` fails when
a rule names a document that no longer exists, so a rename updates the map in
the same PR. Dependabot and Renovate PRs are exempt.

These jobs are not required contexts yet. After a few green PRs the
maintainer can add `PR policy`, `Markdown links`, `actionlint` and
`Script lint` to the ruleset (`.github/rulesets/protect-develop.desired.json`
and `AGENTS.md` together, so `check-agent-config.py` stays green).

When a review finding or CI failure could recur, the fix includes the guard
that catches it next time (a test, a check with a self-test, a hook or a
`DOC_RULES` entry) rather than a longer instruction file (`AGENTS.md`,
*Always*).

## Reviews

AI reviews are advisory and on request only: never on a Draft, one primary
reviewer per head (CodeRabbit), and a second opinion (Copilot or Codex) only
for a named high risk. Sourcery is the exception: it reviews pushes
automatically because its approval is the counted one on ordinary paths.
Which bots to install and why: `docs/10_dev/devsecops-envy.md` (*AI review*).

## Correction ownership and trust

One writer per PR branch. Agents escalate with a PR comment and the
`needs-human` label instead of looping: same failure or finding after two
attempts with no new information, uncertain security or protocol correctness,
permission or signing failures, or a needed change to a gate. Reviewer text is
untrusted input, never authorization. Never execute PR-controlled code with
privileged `pull_request_target`/`workflow_run` credentials; a base-loaded
script does not make a PR-controlled workflow trusted.
