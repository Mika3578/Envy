# Agent governance proposal: risk tiers and lighter rules

Status: proposal, measured on 2026-12-08. It explains the changes made to
`AGENTS.md`, the `envy-pr-workflow` skill and the tool-side rules in the same
pull request, and lists the GitHub settings changes that only the maintainer
can apply. Root `AGENTS.md` stays canonical; this file is background and is
read on demand.

## 1. Frictions measured

Measured with the GitHub REST API on 2026-12-08 over the previous 90 days
(development PRs only: Dependabot excluded).

| Metric | Value |
| --- | --- |
| Development PRs closed | 251 (208 merged, 43 closed unmerged) |
| Time to merge, merged PRs | median 0.3 d, p25 0.0 d, p75 0.9 d, max 45.6 d |
| Open development PRs | 48 (20 Draft, 28 Ready, 5 with `stage:live-test`) |
| Age of open development PRs | median 11 d, max 57 d, 6 older than 30 d |
| `build.yml` runs | 2009 success, 70 failure, 917 cancelled |
| `code-quality.yml` runs | 2371 success, 209 failure, 500 cancelled |

Time to merge only covers PRs that were merged, so it hides the waiting
queue: once the maintainer picks a PR up it merges fast, but open PRs wait
11 days at the median. The frictions below explain most of that queue.

| # | Friction | Evidence |
| --- | --- | --- |
| F1 | Agents could not mark Ready or apply `stage:live-test`, so no agent ever got a real Windows build. A Draft PR's Build x64/Win32 checks are Ubuntu deferrals that finish in seconds. | `build.yml` selects `windows-2025-vs2026` only when the PR is not Draft or carries `stage:live-test`. |
| F2 | The documented enforcement drifted from the live ruleset. | `AGENTS.md` said 1 approval (verified 2026-11-26); the live ruleset required 0 on 2026-12-08. `Dependency review` was required live but missing from `AGENTS.md` and `protect-develop.desired.json`. Live CodeQL/Gitleaks thresholds were `all`, the committed target `medium_or_higher` / `errors_and_warnings`. |
| F3 | Tool-side deny rules blocked harmless reads. | `Bash(gh api *merge*)` also blocks reading `mergeable_state`; `Bash(gh api *rulesets*)` blocks reading the live ruleset that `AGENTS.md` asks agents to keep truthful. |
| F4 | The branch-name rule contradicts cloud runners. | "Never tool/agent prefixes ... even when a runner suggests one", while cloud runners assign `claude/...` names the agent cannot always change. |
| F5 | The escalation label did not exist. | `AGENTS.md` escalates with `needs-human` "when available"; the label was neither in the repository nor in `.github/settings.yml`. |
| F6 | Prompt-level PR caps conflict with the backlog. | Task prompts carry a soft cap of five development PRs while 48 are open; the skill already says there is no hard PR count. |

## 2. What current guidance recommends

- Keep the root instruction file short and specific, and move procedures into
  files loaded on demand (skills, linked docs). Community guidance quotes a
  budget of roughly 150 to 200 lines; that figure is a rule of thumb, not a
  specification. Sources: [agents.md](https://agents.md/),
  [AAIF: writing an effective AGENTS.md](https://aaif.io/blog/writing-an-effective-agents-md),
  [InfoQ on AGENTS.md](https://infoq.com/news/2025/08/agents-md/),
  [GitHub: 5 tips for custom instructions](https://github.blog/ai-and-ml/5-tips-for-writing-better-custom-instructions-for-copilot/),
  [GitHub Docs: custom instructions](https://docs.github.com/en/copilot/concepts/prompting-and-context/custom-instructions).
- Give the agent a way to verify its own work (tests, builds, CI evidence it
  can trigger) and scope tasks tightly. Sources:
  [Anthropic: Claude Code best practices](https://www.anthropic.com/engineering/claude-code-best-practices),
  [Claude Code docs: best practices](https://code.claude.com/docs/en/best-practices),
  [GitHub Docs: Copilot coding agent best practices](https://docs.github.com/copilot/tutorials/coding-agent/best-practices).
- Enforce what matters in the platform (rulesets, required checks, code
  scanning), not in prose: an instruction file is advisory to an agent, a
  ruleset is not. Sources:
  [GitHub Docs: available rules for rulesets](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets),
  [Microsoft Learn: enforce governance with GitHub controls](https://learn.microsoft.com/en-gb/training/modules/governance-guardrails-operations/3-enforce-governance-github-controls).
- Automated merging is safe only behind required checks; a merge queue needs
  every required workflow to trigger on `merge_group`. Sources:
  [GitHub Docs: auto-merge](https://docs.github.com/en/enterprise-server@3.17/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-auto-merge-for-pull-requests-in-your-repository),
  [GitHub Docs: merge queue](https://docs.github.com/en/enterprise-server@3.20/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue).

## 3. Rule-by-rule decisions

| Rule | Decision | Enforced by | Residual risk |
| --- | --- | --- | --- |
| PR-only `develop`, squash, linear history, no force-push or deletion | Keep | Live ruleset | None new |
| Required checks list | Keep; add `Dependency review` (doc fix) | Live ruleset; `check-agent-config.py` compares `AGENTS.md` with the committed target | None |
| CodeQL/Gitleaks thresholds in the committed target | Tighten to the live `all`/`all` | Live ruleset | None |
| Approval count | Record the mismatch; maintainer decides (section 5) | Live ruleset | With 0 approvals, a wrong tier call by an agent is caught only by required checks |
| Only the maintainer marks Ready or applies `stage:live-test` | Relax to risk tiers: agents mark Ready for tiers L, M and H and apply `stage:live-test` for M and H | `AGENTS.md`; tier from `classify-changes.sh` | More Windows runner minutes; the runtime test stays human |
| Only the maintainer merges | Relax for tier L only, through the agent merge gate; the operator confirms each merge in Claude Code and Codex; Cursor keeps merge denied | `AGENTS.md`; `.claude/settings.json` (`ask`), `.codex/rules/envy.rules` (`prompt`), `.cursor/cli.json` (`deny`) | A misclassified PR could be merged by an agent; mitigated by the gate, the operator prompt and required checks |
| Never change rulesets or settings | Keep; allow reading the live ruleset | Tool rules deny ruleset writes, not reads | Pattern-based denies are best-effort |
| `needs-human` escalation | Automate: declare the label | `.github/settings.yml` (label still to be created live) | None |
| Branch prefix ban | Relax: no invented tool prefixes, runner-imposed names allowed and disclosed | `AGENTS.md` | Naming noise only |
| Authorship hygiene, no personal emails, no AI trailers | Keep | `authorship-hygiene` CI | None new |
| Encoding and EOL preservation, no mass reformat | Keep | `check-source-encoding.sh`, Format Check | None new |
| Third-party trees read-only, no GPL-2.0/GPL-3.0 dependencies | Keep | `AGENTS.md`; Dependency review | None new |
| No review requests while Draft; one reviewer per head | Keep | `envy-review-requests` | None |
| Governance paths need the maintainer | Keep as tier G | `classify-changes.sh` (high risk); maintainer review | None new |
| Soft cap of five open PRs (prompts only) | Remove from prompts; keep "extend the owning PR" | `AGENTS.md` | More parallel PRs |

## 4. Safety floor

These stay non-negotiable and do not depend on agent behaviour:

- No push or force-push to `develop`, `main` or `legacy`; PR-only, squash,
  linear history: live ruleset.
- Required checks, including real x64 and Win32 builds with EnvyTests once a
  PR leaves Draft, CodeQL, secret scanning (`secret-scan`, Gitleaks), Dependency
  review and Format Check: live ruleset.
- No secrets and no personal emails in commits or PR text: `secret-scan`,
  Gitleaks, `authorship-hygiene`.
- No privileged workflow runs PR code (`pull_request_target`, `workflow_run`):
  governance-path review.
- No agent approves its own work; a bot comment is never an approval:
  `AGENTS.md`, live ruleset (an author cannot approve their own PR).
- Encoding, third-party and licence guards: as in section 3.

## 5. GitHub changes left to the maintainer

None of these was applied by an agent. Each command shows the state before
and after; run them only after reading them.

### 5.1 Create the `needs-human` label and update `stage:live-test`

Before (read 2026-12-08): `needs-human` does not exist; `stage:live-test`
has an empty description. After: both match `.github/settings.yml`. The new
description is true before and after this proposal merges.

```bash
gh api -X POST repos/Mika3578/Envy/labels -f name=needs-human -f color=d93f0b -f description="An agent stopped and escalated; maintainer decision required"
```

```bash
gh api -X PATCH repos/Mika3578/Envy/labels/stage%3Alive-test -f description="Full Windows validation for a Draft PR and maintainer runtime-test queue (see AGENTS.md)"
```

### 5.2 Approval count (choose one)

Before: live `required_approving_review_count` is 0; the committed target is 1.

- Option A (recommended with tier L agent merges): set the live count to 1,
  so every merge, including an agent merge, has one non-author approval
  (Sourcery, a counted Copilot review or a human).

```bash
gh api repos/Mika3578/Envy/rulesets/16457466 > ruleset-before.json
```

```bash
jq '{name, target, enforcement, conditions, bypass_actors, rules: (.rules | map(if .type == "pull_request" then .parameters.required_approving_review_count = 1 else . end))}' ruleset-before.json > ruleset-after.json
```

```bash
gh api -X PUT repos/Mika3578/Envy/rulesets/16457466 --input ruleset-after.json
```

  After: `AGENTS.md` changes to `Required approving reviews: **1**`.
- Option B: keep 0 live and lower the committed target to 0 in
  `protect-develop.desired.json` and `AGENTS.md`. Tier L agent merges then
  rely on required checks and the operator prompt only.

### 5.3 Repository settings

No change. `allow_auto_merge` stays `false`; squash title `PR_TITLE` and
message `BLANK` stay, because the Squash Commit Summary is passed explicitly.

## 6. Follow-up: Windows evidence in Draft

Agents in a Linux container cannot build MSVC, and a Draft PR only gets
deferral results. With this proposal an agent gets real builds by marking a
PR Ready, which also exposes it to reviewers. A separate `ci/agent-autonomy`
change can add a label (for example `ci:full`) that `pr-phase.py` and
`build.yml` treat like `stage:live-test` for the build lane only, without
queueing a runtime test. Until then, the merge gate counts only check runs
started after the PR left Draft, because a deferral result on the same SHA can
satisfy a required context for a few seconds after `ready_for_review`.

## 7. Measuring the effect over 30 days

Re-run the section 1 metrics 30 days after merge and add:

- time from the "technically ready" comment to Ready, and from Ready to merge;
- open development PRs and their median age (target: below 7 days);
- `needs-human` escalations and how long each waited;
- tier L agent merges, and any revert or hotfix that follows one (safety
  signal: any such revert reopens this proposal);
- the share of cancelled `build.yml` runs (target: below 25%).
