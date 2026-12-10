# Envy DevSecOps map (cost-minimal, Windows-first)

**Last Updated:** 2026-12-10
**Repo:** [Mika3578/Envy](https://github.com/Mika3578/Envy) (not upstream GetEnvy/Envy)
**Full measured CI audit:** [CI_AUDIT_2026-09.md](CI_AUDIT_2026-09.md)

## Principle

Deterministic tools **decide** mergeability. Probabilistic AI **advises**.
Humans retain authority on risky protocol/network/crypto changes.

```text
Cursor Agent → PR → CodeRabbit (advisory)
                  → reviewdog/clang-tidy (advisory)
                  → MSVC + EnvyTests + Format
                  → CodeQL + Sonar + gitleaks
                  → resolved threads (AI reviews advisory, on request)
                  → maintainer manual squash (curated body; auto-merge off)
                  → develop
```

Personal repositories may not support Merge Queue; **do not block** on enabling
it. Prefer strict required checks, update-branch, and **manual squash merge**
with a curated squash body (`.agents/skills/envy-pr-workflow/SKILL.md`, *Squash Commit Summary*). Keep GitHub auto-merge **off**.

## Local commands

| Command | Role |
| --- | --- |
| `.\scripts\ci-fast.ps1` | Pre-push: optional clang-format dry-run on changed C/C++ (warn if missing), conflict-marker scan |
| `.\scripts\ci-verify.ps1` | Local MSVC gate: ci-fast + Envy x64 Release + EnvyTests x64 + run tests |
| `.\scripts\ci-verify.ps1 -Full` | Also Envy/EnvyTests Win32 + run Win32 tests; **requires** clang-format on PATH |

These approximate GitHub gates; they do **not** replace CodeQL, Sonar, or
secret scanning.

## Merge blockers (develop ruleset)

Target required status checks: Build x64 Release, Build Win32 Release,
Lint build files, Vcpkg manifest sanity, Format Check, secret-scan,
Analyze (c-cpp), Dependency review and SonarCloud Code Analysis
(`.github/rulesets/protect-develop.desired.json`). Documentation Check and the
duplicate gitleaks status remain visible as advisory checks; Protect develop
does not require them as status contexts.

SonarCloud Automatic Analysis exclusions for vendored trees:
`docs/10_dev/sonarcloud-exclusions.md` / `.sonarcloud.properties`. Do not
relax Quality Gate thresholds to pass.
Windows Builds: Draft without `stage:live-test` may emit an ubuntu deferral
notice (not a Windows build). Ready and `stage:live-test` always run real
x64 + Win32 Release + EnvyTests, including docs-only PRs. Classifier path
flags never skip those Ready/live-test jobs.

BLOCK (native GitHub review rules on Protect develop):

- **Approving review:** the committed target
  (`.github/rulesets/protect-develop.desired.json`) requires **1** GitHub
  review from a reviewer other than the PR author; read the live value with
  `gh api repos/Mika3578/Envy/rules/branches/develop` (drift:
  `docs/00_index/KNOWN_INCONSISTENCIES.md`). In this solo-maintainer
  repository it comes from **Sourcery** (`sourcery-ai[bot]`, free for OSS)
  or **GitHub Copilot Code Review** when repository Copilot settings let its
  review count, and from the maintainer on PRs someone else opened
  (`docs/10_dev/pr-workflow.md`, *Who approves*, D-028). Never manufacture
  approval with Actions/self-approval.
- Dismiss stale reviews on new commits (**on**)
- Require approval of the most recent reviewable push (**off** — intentional)
- Resolve all review conversations / threads
- Force pushes blocked (`non_fast_forward`); branch commits are not required
  to be signed by Protect develop.
- Code scanning merge protection: CodeQL + Gitleaks (current thresholds)
- GitHub **Code Quality** severity **All** (live). Code Quality complements —
  it does not replace — SonarCloud/CodeQL/MSVC/tests for the C++ core.
- Copilot ruleset target: `review_on_push` **off**, draft review **off**.
- No draft; squash only on `develop`; linear history; **no bypass actors**

ADVISORY: CodeRabbit, clang-tidy + reviewdog, Snyk (when present), Cursor Bugbot
(optional / paid — not primary), zizmor, the Repo policy jobs until promoted
(`docs/10_dev/pr-workflow.md`, *Repository policy checks*), and OpenSSF
Scorecard (`.github/workflows/scorecard.yml`: weekly and on `develop` pushes,
results in the Security tab under the `Scorecard` tool, not published to the
public API, not gated by the code scanning rule).

CodeQL runs the `security-and-quality` suite (a superset of
`security-extended`) for every analysed language; the C/C++ config also lists
`security-extended` explicitly (`.github/codeql/`).

Never require CodeRabbit or Bugbot as the sole merge gate. Native checks and
GitHub review rules are the merge authority.

## Dependency automation

| Tool | Owns | Notes |
| --- | --- | --- |
| Dependabot | vcpkg, `Remote/tests` npm, GitHub Actions | `.github/dependabot.yml`; grouped non-major updates; no blind automerge |
| Renovate | — (retired) | Removed; do not reintroduce alongside Dependabot for the same ecosystems |

Do not reintroduce Renovate or another bot for an ecosystem already listed in
`.github/dependabot.yml` unless a dedicated PR documents the missing feature and
exact non-overlap boundary.

## AI review

| Tool | Role | Repository control |
| --- | --- | --- |
| CodeRabbit | Default primary reviewer, on request (`@coderabbitai review`) | `.coderabbit.yaml`: `auto_review.enabled: false` |
| Sourcery (`sourcery-ai[bot]`) | Counted approver on ordinary paths: real `APPROVED` review; auto-reviews pushes, withdraws the approval after five automatic reviews until `@sourcery-ai review` | Free for OSS — already installed |
| GitHub Copilot Code Review | Second opinion on high risk; counted approver on non-governance PRs when approvals are on (generally available since 2026-10-28, limited to an allowed path list); effort *Balanced* by default, *Max* (several models, public preview) for high-risk PRs | Ruleset: `review_on_push` and draft review **off**; repository Copilot settings for approvals and paths; reads `.github/copilot-instructions.md` and `.github/instructions/` |
| Codex (`@codex review <risk>`) | Second opinion on high risk; reports P0/P1 from `AGENTS.md` *Review guidelines* | ChatGPT Codex connector settings (automatic reviews off) |
| Gemini | Optional second reviewer (`/gemini review`, if the app is installed) | External app settings only |
| cubic, Cursor Bugbot | Not requested routinely; both currently review pushes automatically (`cubic-dev-ai[bot]`, `cursor[bot]`), which duplicates threads | External app settings only |
| reviewdog + clang-tidy | Advisory line annotations | Workflows |

Request policy: `.agents/skills/envy-review-requests/SKILL.md` (one primary
reviewer per HEAD, a second only for a named risk, never automatic per push).

CodeRabbit skips a PR above its file limit (100 files for this repository),
counted after `reviews.path_filters`. `.coderabbit.yaml` filters out the
generated rule and skill copies, retired agent adapters, hash-locked tool
pins, archives and `CHANGELOG.md`, which CI already checks; the real fix for a
large PR is to split it (`envy-pr-workflow`, *Size and splitting*).

**Recommended set for a solo maintainer.** Every reviewer reads `AGENTS.md`
from the PR head, so the rules are written once:

1. CodeRabbit on request: the primary reviewer; it also reads `CLAUDE.md`,
   `.claude/rules/` and the skills.
2. Sourcery on automatic: the counted approval on ordinary paths (D-025).
3. Codex or Copilot: one second opinion on high-risk PRs only.
4. Off or uninstalled: cubic and other per-push reviewers, Amazon Q (below).
   Fewer bots means fewer duplicate threads to answer and resolve.

Governance PRs end with the maintainer's review of the final diff and squash
merge; GitHub cannot keep Sourcery's approval off them, so that review is the
human gate (D-028).

**Sourcery request discipline** (maintainer decision 2026-11-26): Sourcery
reviews pushes automatically and its real `APPROVED` review counts toward the
single required non-author approval on ordinary paths. After five automatic
reviews it withdraws the approval until re-requested with
`@sourcery-ai review` on the current head — re-request instead of assuming
the approval persists across pushes (dismiss-stale also applies). Governance
paths count Sourcery's approval too; their human gate is the maintainer's
review and merge (D-028).

**Maintainer action outside git:** apps that still review automatically on
open or on every push (observed on recent PRs: cubic) must be switched to
manual or on-request mode in their own dashboards; repository files cannot do
it. **Sourcery is the deliberate exception:** its push-triggered reviews are
the counted-approval path (2026-11-26 decision), so it stays on automatic.
Amazon Q Developer is being uninstalled (AWS support for its GitHub App ends
2027-01-30). Keep auto-fix/auto-commit features off for every app.

High-risk paths (extra bar before merge): G1/G2, ED2K/Kad, BitTorrent, NMDC/ADC,
Network/NAT, packet parsing, crypto, threading/locking, serialization, Remote.
Require a regression/protocol test, explicit “no wire-format change”, or reference
comparison notes.

## Manual setup (cannot be completed from repo files alone)

1. **CodeRabbit GitHub App** — If reviews do not appear on ready (non-draft) PRs, open
   GitHub → Settings → Applications → Installed GitHub Apps → **CodeRabbit** → Configure → **Mika3578/Envy**.
   Config: `.coderabbit.yaml` (`drafts: false`, advisory only). Repos with fewer than 10 stars may require a manual `@coderabbitai review` / checkbox trigger.
2. **GitHub Copilot Code Review (safe AI approval)** — Repository
   Settings → Copilot → Code review (UI-only; not in the ruleset API):
   - Review effort: **Balanced**
   - **Allow Copilot to approve pull requests:** ON
   - **Allow Copilot approvals to count toward merge requirements:** ON
   - Path allowlist (≤15 globs; every changed file must match, or the
     approval does **not** count). Do **not** leave the allowlist blank:
     a blank list matches every path and would let Copilot’s `APPROVED`
     count on privileged governance changes (`AGENTS.md`, `CLAUDE.md`,
     `.agents/**`, `.claude/**`, `.cursor/**`,
     `.github/copilot-instructions.md`,
     `.github/settings.yml`, `.github/workflows/**`, `.github/rulesets/**`,
     and gate scripts under `.github/scripts/`). Those files are loaded
     from the PR head, so counted Copilot approval on them is a
     self-authorization loop. Prefer an ordinary-code allowlist such as:
     `Envy/**`, `HashLib/**`, `Plugins/**`, `TorrentEnvy/**`,
     `Unpacker/**`, `SkinBuilder/**`, `Remote/**`, `Services/**`,
     `tests/**`, `docs/**`, `Languages/**`, `Skins/**`, `Data/**`,
     `Installer/**`, `Visual Studio/**` (adjust within the 15-glob cap).
     Omit `AGENTS.md`, agent folders and `.github/**` from the allowlist. PRs that touch
     privileged paths then do not count Copilot's approval; Sourcery's still
     counts, and the maintainer's review and merge is the human gate
     (D-028). Skill
     `.agents/skills/envy-code-review/SKILL.md` also forbids Copilot
     `APPROVED` on those paths (defense in depth; UI allowlist is the
     independent control). Manual squash merge stays required.
   - Request Copilot only per `.agents/skills/envy-review-requests/SKILL.md`;
     keep review-on-push and draft review **off** in the ruleset.
   Assessment ≠ approval. Copilot-authored PRs still need a human.
   A Copilot `APPROVED` review is not proof of correctness (business
   logic, production behavior, missed security, performance, or
   architecture). Independent checks (builds, EnvyTests when C++
   changes, CodeQL, SonarCloud, gitleaks, and secret-scan) stay
   required.

   **How merge proof works (GitHub, public preview since 2026-09-01):** By
   default Copilot leaves a **Comment** review, which does **not** satisfy
   Protect develop. With **both** Auto-approval toggles on (see above), Copilot
   can submit a real **`APPROVED`** review on the current head when it considers
   the pull request ready. The **approval assessment** in the overview comment
   is informational only and never counts. New commits dismiss Copilot’s
   approval like a human’s; re-request after mergeability returns. Official
   references:
   [Using Copilot code review](https://docs.github.com/en/copilot/how-tos/agents/copilot-code-review/using-copilot-code-review),
   [Configure code review](https://docs.github.com/en/copilot/how-tos/copilot-on-github/set-up-copilot/configure-code-review),
   [Changelog: Copilot can approve PRs](https://github.blog/changelog/2026-09-01-copilot-code-review-can-now-approve-pull-requests/).

   **Request a review on demand** (review-on-push stays off):

   ```powershell
   gh pr edit <N> --repo Mika3578/Envy --add-reviewer copilot-pull-request-reviewer
   ```

   Copilot reads `.github/copilot-instructions.md` and
   `.agents/skills/envy-code-review/SKILL.md` from the **PR head** branch;
   those files allow **`APPROVED`** only outside governance paths and when
   nothing blocks. A Copilot `APPROVED` counts toward the single required
   approval when the toggles are on and the allowlist covers the diff;
   otherwise it gates nothing.

   **Verify approval counts before merge:**

   ```powershell
   gh pr view <N> --repo Mika3578/Envy --json mergeable,mergeStateStatus,reviewDecision
   gh api repos/Mika3578/Envy/pulls/<N>/reviews --jq "[.[] | select(.user.login==\"copilot-pull-request-reviewer\") | {state, commit_id, submitted_at}] | last"
   ```

   Expect `state: APPROVED` on the PR head commit, `reviewDecision: APPROVED`
   (or mergeable with approval satisfied), and merge blocked only by
   non-review gates if any remain. If you only see `COMMENTED` or an overview
   assessment, the UI toggles, org policy, or path allowlist still block
   counting — or auto-approval did not run; re-request on a mergeable head.

   **Org/enterprise:** If counting stays off, check organization Copilot policy
   (“Count Copilot approvals toward merge requirements”) is not **Disabled
   everywhere** for this repository.
4. **Merge Queue** — **Optional** on personal accounts. Do not treat Merge Queue as required for an operational workflow. Use **manual squash merge** (curated squash body; live `squash_merge_commit_message: BLANK`), update-branch, and strict required checks. Do **not** enable squash auto-merge when a curated squash body is required (`AGENTS.md` rule 16).
5. **Protect develop (live)** — Source of truth is
   **Settings → Rules → Protect develop** (re-check via API before changing
   docs; do not assume D-025 or older write-ups match the live ruleset):
   - Required approvals: **0** live (`required_approving_review_count: 0`,
     re-verified 2026-12-09). Maintainer decision 2026-12-09 (D-028): keep
     the target at **1**, met by Sourcery or Copilot; the patch command is in
     the governance PR. Review threads are still treated before merge, and
     governance paths end with the maintainer's review (Sourcery is not
     path-gated by the ruleset).
   - Dismiss stale pull request approvals when new commits are pushed: **on**
   - Require approval of the most recent reviewable push: **off**
   - Require conversation resolution before merging: **on**
   - Additional approval for unattributed Copilot PRs: **off** for the
     solo-maintainer/agent workflow
   - Allowed merge methods: **squash** only
   - Require branches up to date before merging: **on**
   - Signed commits: **off for develop**; block force
     pushes: **on**; deletion blocked; bypass list: **empty**
   - Code scanning: CodeQL + Gitleaks with existing thresholds unless a
     separate measured change justifies tightening
   - GitHub Code Quality: severity **All** (live)
   - Restrict code coverage: **off for now** — do not enable until PR coverage
     data is uploaded reliably and a baseline has been measured
   - Copilot ruleset: review new pushes **off**; review drafts **off**
6. Labels: keep `vcpkg`, `npm`, `github-actions`, `major`, `dependencies`, `ci`.

## CI load (measured 2026-12-09)

A Ready product PR runs about 34 job-minutes; the critical path is
*Build x64 Release* (about 9.5 min, `windows-2025-vs2026`). A Draft PR defers
the Windows builds to Ubuntu (about 14 job-minutes). Changes made after the
audit, and duplicates kept on purpose:

| Item | Decision |
| --- | --- |
| MSVC *Static Analysis* cron | Daily → weekly. Every `develop` push already runs it; 23 of 30 daily runs re-analysed an unchanged commit (about 10.5 Windows minutes each). |
| clang-tidy cron | Removed. It re-linted the last 25 hours of commits that the `develop` push run had already linted, or found nothing. |
| *Documentation Check* link and README steps | Removed. The network link checker (deprecated action, `continue-on-error`) and the README notice duplicated Repo policy's *Markdown links* and *PR policy*; the interop self-test stays. |
| CodeQL on every PR, all languages | Kept: code scanning merge protection expects every configured language on each PR, so path filters would leave it waiting. |
| `labeled` / `unlabeled` reruns of Build and Code Quality | Kept: a filtered rerun would cancel the real run and post *skipped* required checks, which GitHub counts as passing. |
| Repo policy on `edited` | Kept for all four jobs for the same reason (a skipped run would replace a failing one on the same commit); they take seconds. |
| Static analysers (CodeQL, Sonar, MSVC, cppcheck, clang-tidy) | Overlap accepted for now: only CodeQL and Sonar gate merges. MSVC analysis only uploads an artifact; either upload SARIF (`microsoft/msvc-code-analysis-action`) with a triaged baseline or retire it, by maintainer decision. |

Linux and macOS: the CMake slice does not build outside Windows yet
(`HashLib/stdafx.h` needs `sdkddkver.h`, and `ENVY_USE_ASM` needs MASM). Add
an OS matrix job once a portable target builds, and gate it through one
aggregate required check so new platforms do not change the ruleset.

## Agent PR back-pressure

There is no numeric cap on open development PRs. Before opening a PR, check
the open PRs that touch the same files and extend or finish the owning PR
instead of opening an overlapping one (`AGENTS.md`, *Always*). Dependabot PRs should stay grouped.

## QA assurance traceability

- Status: draft recommendation matrix; it does not change policy or a merge gate.
- Scope: QA evidence and integration decisions, independent of the Preview 2 release decision.
- Source of truth: the live ruleset, SHA-bound GitHub runs, build and release workflows, and [EnvyTests](../../tests/README.md).

### Evidence baseline — 2026-12-10

- **Cumulative build:** `develop` at [`9bae5633`][qa-tip] contains the Preview 2 train through [#639][qa-639]. The [push build][qa-tip-build] ran x64 and Win32 Release, EnvyTests **921/921 on each**, and both package-content checks. The archived manifests record `head = built_commit = 9bae5633`, prior tip `c6181c28` as `base`, and manual runtime **NOT_RUN**. The [push CodeQL run][qa-tip-ql] is separate from PR C++ analysis, which uses no-build mode. Neither result proves production invariants or release readiness.
- **PR builds may test a different SHA:** [#647][qa-647]'s [build][qa-647-build] reports **932/932 on both architectures**. Both archived manifests name PR head `a0d296f8`, base `9bae5633`, and built test merge `ff4e12ae`. Manual QRP runtime was **NOT_RUN**. The test-merge SHA is neither the PR head nor an eventual squash commit.
- **Protection:** [Protect develop][qa-rules] required **0** approvals (policy target **1**), strict base sync, thread resolution, squash-only, the nine checks above, and all-severity Code Quality and CodeQL/Gitleaks protection. No Copilot ruleset rule was present on `develop`; Copilot approval/counting UI was not verifiable. Repository squash defaults did not match the curated-body documentation. This is drift to reconcile, not a basis for weakening protections ([#93][qa-93]).
- **Packaging versus live:** [#640][qa-640]'s binary-package exclusions are on `develop` ([deployment guide](../DEPLOYMENT.md)); the last observed [release dry-run][qa-package] verified assets at **`ff972ca8`**, before the train. Build package checks are not a fresh release dry-run or a manual install/upgrade/uninstall. No Preview 2 tag or release was observed. Secure updater ([#535][qa-535]) and LibGFL source redistribution ([#404][qa-404]) remain separate from this freeze.

Evidence states describe a **specific control and candidate**, not the color of
its GitHub context: **PASS** = ran and satisfied the criterion; **FAIL** = ran
and found a failure; **NOT_RUN** = applicable but deferred, missing, stale,
cancelled, inconclusive, or unavailable (record the reason, including infra
failure); **N/A** = not applicable, with a policy-defined reason. Report all four
while advisory. Before any future enforcement, require fresh PASS for mandatory
controls and accept N/A only for a documented non-applicable class. Never
infer PASS from a skip, neutral conclusion, zero tests or review summary.
An applicable runtime test remains **NOT_RUN** until it was executed and the
result is tied to the candidate artifact; a green build cannot replace it.

### Recommendation matrix

Priority is for QA sequencing, not release blocking. Maintenance cost: **L**
existing workflow/doc upkeep, **M** continuing fixtures or runner checks, **H**
specialized infrastructure or sustained triage. Decisions are proposed, not policy.

| ID / priority / cost | Problem, evidence, coverage and gap | Existing issue/PR and dependency | Acceptance and validation | Decision and reason |
| --- | --- | --- | --- | --- |
| QA-01 / P0 / L · Risk classification | The [current classifier](../../.github/scripts/classify-changes.sh) reports risk as a diagnostic; QHT, GGEP and updater-only paths lack the intended HIGH classification. [#651 lint][qa-651-lint] passes path, uncertainty and output fixtures; no downstream enforcement. | [#651][qa-651] replaces closed [#649][qa-649] at the same head. Reconcile classifier edits with [#488][qa-488]; feeds QA-02/06, not Windows scheduling. | One path-derived taxonomy, including both rename paths and unknown paths; author may raise, not lower; mixed-path, empty/unavailable diff, known HIGH and safe-output fixtures; preserve lane behavior for representative diffs. | **Adapt** the verified delta into the chosen owner; no second classifier or reliance on advisory risk as a trust signal. |
| QA-02 / P0 / L · Behavioural evidence | [Current template](../../.github/pull_request_template.md) and review skill lack a compact production/failure-path evidence contract. [#648][qa-648] adds it and classifies findings; it does not supply execution evidence. | Reconcile [#648][qa-648] with [#488][qa-488]'s rewritten template and relocated skill. QA-01 owns machine terms. | One template and skill; evidence of callers, ownership, failure sequences, type coverage, wire/compatibility, or reasoned N/A. Validate a docs-only example and a stateful example. | **Adapt** the narrow checklist; don't land both competing procedural rewrites. |
| QA-03 / P0 / M · QRP reset state | [OnReset][qa-qht] on the audited tip still changes state before rejection. [#647][qa-647] preserves state and tests the actual type with the shared `ApplyReset` body; real `OnReset` entry, master and neighbour are not linked by the test. Allocation failure is simulated at the helper seam. | Follow-up to landed [#639][qa-639]; independent of [#650][qa-650] and governance. | Retain rejection and successful transition tests for bitmap, dimensions and membership, plus allocation-failure coverage. Verify both Windows logs and built provenance after a head/base change; record the separate runtime decision. | **Adopt** in the existing PR, with its test boundary stated; don't equate the stub with end-to-end coverage. |
| QA-04 / P0 / L · GGEP caller contract | Both uptime destinations are zero-initialized ([G1Neighbour][qa-g1n], [G1Packet][qa-g1p]). Both senders use [`WriteVary`][qa-ggep-writer], so valid Envy encodings include one to three bytes. [#650][qa-650] would reject those, despite claiming no valid-peer impact; it also fails [Format Check][qa-650-format] on encoding. Empty `ReadByte` is separate; the current version callers gate the length. | Follow-up to [#639][qa-639] only; no dependency on #647, #488 or the classifier. | Preserve acceptance of benign one-to-four-byte uptime values through both callers; verify no wire change via producer/consumer regression and Windows logs. Preserve origin bytes if any fix remains and use the correct changelog attribution if needed. | **Reject** the four-byte guard as written. **Adapt** in the existing PR only if a verified defect remains; begin with test evidence, not a Preview 2 code change. |
| QA-05 / P0 / M · Distinct review | Advisory comments, independent behavioural challenge, a GitHub `APPROVED`, and maintainer authority are separate. At the audited tip, [#488][qa-488]'s proposed D-028 was not policy on `develop`. | [#93][qa-93], [#596][qa-596], [#488][qa-488], [#648][qa-648]; approval policy is outside the scope of this matrix. | Check independence, exact reviewed SHA, actual review state and replies/resolutions. Sample one ordinary and one privileged change, with no draft review request or self-approval. | **Adapt** one distinct HIGH-only challenge, not automatically another paid reviewer; **defer** any change to counted approvers or governance exceptions to the separate policy decision. |
| QA-06 / P0 / M · Gate semantics and SHA | A [Draft log][qa-deferred] proves `SUCCESS` can mean Windows NOT_RUN. [#488][qa-488] contains an advisory runtime-attestation *Merge gate* and a separate train check reader, not a complete aggregate. Its patch-id can survive a base change and its workflow comes from the candidate. | [#642][qa-642] closed into [#488][qa-488]; QA-01 for classification, QA-08 for provenance, [#93][qa-93] for enforcement decisions. | Reuse the reader; verify workflow/job and issuer, candidate HEAD, intended base, actual checkout, run attempt and phase. Canary Draft/Ready, legitimate N/A, stale/rebased/missing/cancelled runs, wrong issuer and missing test report. Trusted enforcement must be independent of PR-controlled YAML; app identity alone is insufficient. | **Adapt** advisory evidence first; **reject** duplicating the gate or requiring a PR-controlled aggregate as authority. Keep existing checks. |
| QA-07 / P1 / M · Cumulative `develop` | [Push build][qa-tip-build] and [traced CodeQL][qa-tip-ql] prove a tested integration tip, not cross-PR behaviour beyond their assertions. [#488][qa-488]'s train waits for push checks; not yet deployed. | [#596][qa-596] and [#488][qa-488]; QA-03/04 produce risk-specific regressions; QA-06 defines check semantics. | Record and test the actual squash tip; match push event and built SHA. Treat cancelled/missing push evidence as NOT_RUN, retain last validated tip and add cross-change assertions where warranted. | **Adopt** cumulative reuse of existing push CI, not a duplicate build or new merge path. |
| QA-08 / P1 / M · Live smoke and provenance | [Windows composite](../../.github/actions/windows-msbuild/action.yml) records built/head/base, platform and digests today. [#645][qa-645]'s [PR run][qa-645-build] has 900/900 on both architectures, but legacy and LSD are NOT_RUN there. Successful [legacy][qa-645-legacy] and [LSD][qa-645-lsd] dispatches used different trees. | [#645][qa-645] owns startup evidence; depends on landed [#638][qa-638] and [#548][qa-548] for the feature-specific scenarios, not on #488 for operation. Coordinates runtime handoff with QA-06/09. | Refresh against current `develop`; archive scenario outcome, platform, runner/toolset, totals and artifact IDs/digests. Preserve incomplete results (firewall/telemetry, Win32 DLL origin, control inactivity); publish smoke outcome independent of advisory step success. | **Adapt** the existing advisory pilot; require reproducible evidence on fresh x64 and Win32 before considering any gate. Startup is not installer or live protocol. |
| QA-09 / P0 / M · Packaging and dependency provenance | [Release workflow](../../.github/workflows/release.yml) and [package verifier](../../scripts/release/README.md) check structure/checksums; last release dry-run is stale. [#646][qa-646]'s archive checksum and ten imported bzip2 files match upstream; its Draft Windows deferral does not prove the DLL in the shipped installer/ZIP. | [#400][qa-400] / [#646][qa-646] own vendor update; [#83][qa-83] is separate vcpkg reconciliation; [#404][qa-404] concerns exclusions/redistribution. #645 is not a prerequisite. | Verify x64/Win32 exports, DLL version and benign operation in CI and the selected installer/ZIP; bind real test logs, fresh release dry-run and maintainer install/launch/upgrade/uninstall evidence. Note unsigned Preview 2 and exact runtime scope. | **Adopt** candidate-bound release evidence; **adapt** #646 within its own scope if selected. No dependency modernization or release operation implied. |
| QA-10 / P1 / M · Sanitizers | [Unpacker validation](unpacker-validation.md) documents focused Windows ASan; no general sanitizer gate. The [CMake slice](../../CMakeLists.txt) is not an MFC build. | [#229][qa-229], [#91][qa-91], [#161][qa-161]; [#614][qa-614] is an open advisory portability candidate, not required for MSVC Unpacker. | Prove reproducible x64 MSVC ASan on focused tests and Clang ASan/UBSan on one portable target. Record toolchain, exercised code, diagnostic rate and runner cost; keep MSBuild authoritative. | **Adapt** focused/advisory after freeze; **defer** full MFC sanitizer CI until it can produce useful signal. |
| QA-11 / P2 / M · Fuzzing | No audited first-party continuous fuzz target. Helper-only coverage cannot observe MFC object lifetime. | [#229][qa-229] owns scope; needs a suitable [#91][qa-91] parser seam and QA-10 instrumentation for the chosen target. | One bounded offline portable target and benign corpus; check determinism, seed/licence provenance, resource limits, useful coverage and triage cost. No public network or exploit fixtures. | **Defer** continuous or required fuzzing; consider one advisory pilot when the seam and triage owner exist. |
| QA-12 / P2 / M · Coverage | EnvyTests totals and Code Quality are not changed-line, branch or invariant coverage. No audited PR coverage baseline. | [#91][qa-91], [#229][qa-229]; measure on the same portable target as QA-10 first. | Report file, branch, exclusions, instrumentation mode, SHA and repeatability; distinguish uncovered branches from uninstrumented code. No blanket percentage target. | **Defer** a required threshold; **adapt** measured coverage to find missing cases. |
| QA-13 / P2 / M · Mutation and effectiveness | A passing test does not prove sensitivity. #647 distinguishes production-path test from helper model; #488 reports tooling negative controls. | QA-02/03/06 and existing [EnvyTests](../../tests/README.md); no dedicated duplicate PR. | Use one benign offline negative control per pilot (e.g. stale-record acceptance or a synthetic observer rejecting an expected transition). Measure killed vs surviving controls, nondeterminism, and cost. | **Adopt** targeted negative controls; **reject** compulsory repo-wide mutation. |
| QA-14 / P2 / M · Differential/interoperability | [References](../30_protocols/REFERENCE_IMPLEMENTATIONS.md) and [interop harness](../../tools/interop/README.md) already separate protocol and live outcomes. Existing golden vectors are not comprehensive reference-client runs. | [#91][qa-91], [#625][qa-625] for ED2K/Kad, existing protocol owners and harness; no dependency on QA-10/11. | Compare one benign spec-defined or golden case against a pinned reference; cite version/licence and explain intentional divergence. Keep portable comparison and real Windows interop separate. | **Adapt** existing assets for HIGH compatibility changes; **defer** a broad differential lane or duplicate harness. |
| QA-15 / P1 / L · Hygiene and cost | [#650][qa-650] demonstrates value of encoding checks. [#488][qa-488] owns hooks, policy checks, drift reporting and schedule consolidation. Advisory clang-tidy and cppcheck are not behavioural evidence. Observed queue: 44 open development PRs, 4 drafts. | [#488][qa-488] and [#596][qa-596]; [#93][qa-93] for drift, not gate simplification. | Compare check catches, run minutes, reruns on unchanged SHA and review effort; keep one thread/status summary and one review round per stable head under current policy. No weakened checks, new permissions or required apps. | **Adapt** evidenced savings in existing owners; **reject** more bots or mandatory gates before measured value. |
| QA-16 / P2 / L · False-positive discipline | [PushDonkey][qa-ed2k] and [`Send`][qa-ed-send] have complementary ownership on failed send; [#621][qa-621] tests cover callback admission, not packet lifetime. | [#621][qa-621] landed; separate [#625][qa-625] work only if ownership changes. | Re-read success/failure ownership and require a production-path lifetime test if the contract changes. Do not reopen an issue for a hypothetical double release. | **Reject** an ED2K patch based on that finding; retain the evidence gap for relevant future changes. |

### Integration order

- **Observed history:** the release train is on [the audited tip][qa-tip].
  #639 precedes #647 and #650. #645 branches from before the train, so its
  feature-specific cases depend on #638 and #548 being in the **built tree**.
  #646 is independently based on `develop`, not on any QA PR.
- **Ownership collisions, not stack parents:** #488 and #648 both edit
  `AGENTS.md`, the template, the review skill, PR workflow and automation docs;
  #488 relocates the review skill. #488 and #651 both edit the classifier and
  its fixtures; #648, #651 and #645 all touch the automation doc. Reconcile
  in the selected existing PR or its successor after the owner chooses the
  boundary. #642's closed work is in #488; [#641][qa-641] and [#559][qa-559]
  merged into #488's branch, not directly into `develop`.
- **Separate GGEP follow-up:** the four-byte guard proposed in #650 is
  rejected for compatibility. Any benign DU regression or revised code
  belongs to that follow-up, outside this matrix and the Preview 2 freeze.
  #647 and #646 have separate maintainer decisions. Governance/evidence
  candidates and portable pilots can wait without blocking a release decision.

### Follow-up on the audited heads

[#650][qa-650] at `cb3f3a02` removes the four-byte guard and adds a
compatibility test. It checks golden little-endian bytes and both
producer/consumer paths using extracted production statements. An isolated
GCC run passed with the existing readers and failed when both extracted
readers were restricted to four bytes. Windows execution on that head
remains to be verified.

The [canonical review skill](../../.agents/skills/envy-code-review/SKILL.md)
incorporates the behavioural evidence requirements from [#648][qa-648].
The PR template points to that skill. The evidence procedure uses advisory
classification and leaves the approval policy to its existing owners.

[qa-tip]: https://github.com/Mika3578/Envy/commit/9bae5633f74234defbc5f25c835463e01da09309
[qa-tip-build]: https://github.com/Mika3578/Envy/actions/runs/48499135399
[qa-tip-ql]: https://github.com/Mika3578/Envy/actions/runs/48499135068
[qa-package]: https://github.com/Mika3578/Envy/actions/runs/48042747832
[qa-rules]: https://github.com/Mika3578/Envy/rules/16457466
[qa-83]: https://github.com/Mika3578/Envy/issues/83
[qa-91]: https://github.com/Mika3578/Envy/issues/91
[qa-93]: https://github.com/Mika3578/Envy/issues/93
[qa-161]: https://github.com/Mika3578/Envy/issues/161
[qa-229]: https://github.com/Mika3578/Envy/issues/229
[qa-400]: https://github.com/Mika3578/Envy/issues/400
[qa-404]: https://github.com/Mika3578/Envy/issues/404
[qa-535]: https://github.com/Mika3578/Envy/issues/535
[qa-596]: https://github.com/Mika3578/Envy/issues/596
[qa-625]: https://github.com/Mika3578/Envy/issues/625
[qa-488]: https://github.com/Mika3578/Envy/pull/488
[qa-548]: https://github.com/Mika3578/Envy/pull/548
[qa-559]: https://github.com/Mika3578/Envy/pull/559
[qa-614]: https://github.com/Mika3578/Envy/pull/614
[qa-621]: https://github.com/Mika3578/Envy/pull/621
[qa-638]: https://github.com/Mika3578/Envy/pull/638
[qa-639]: https://github.com/Mika3578/Envy/pull/639
[qa-640]: https://github.com/Mika3578/Envy/pull/640
[qa-641]: https://github.com/Mika3578/Envy/pull/641
[qa-642]: https://github.com/Mika3578/Envy/pull/642
[qa-645]: https://github.com/Mika3578/Envy/pull/645
[qa-645-build]: https://github.com/Mika3578/Envy/actions/runs/48452397003
[qa-645-legacy]: https://github.com/Mika3578/Envy/actions/runs/48398759471
[qa-645-lsd]: https://github.com/Mika3578/Envy/actions/runs/48427174783
[qa-646]: https://github.com/Mika3578/Envy/pull/646
[qa-647]: https://github.com/Mika3578/Envy/pull/647
[qa-647-build]: https://github.com/Mika3578/Envy/actions/runs/48511084926
[qa-648]: https://github.com/Mika3578/Envy/pull/648
[qa-649]: https://github.com/Mika3578/Envy/pull/649
[qa-650]: https://github.com/Mika3578/Envy/pull/650
[qa-650-format]: https://github.com/Mika3578/Envy/actions/runs/48505141704/job/149009024390
[qa-651]: https://github.com/Mika3578/Envy/pull/651
[qa-651-lint]: https://github.com/Mika3578/Envy/actions/runs/48506189358/job/149012564942
[qa-deferred]: https://github.com/Mika3578/Envy/actions/runs/48504936987/job/149008444140
[qa-qht]: https://github.com/Mika3578/Envy/blob/9bae5633f74234defbc5f25c835463e01da09309/Envy/QueryHashTable.cpp#L635-L688
[qa-g1n]: https://github.com/Mika3578/Envy/blob/9bae5633f74234defbc5f25c835463e01da09309/Envy/G1Neighbour.cpp#L677-L705
[qa-g1p]: https://github.com/Mika3578/Envy/blob/9bae5633f74234defbc5f25c835463e01da09309/Envy/G1Packet.cpp#L726-L756
[qa-ggep-writer]: https://github.com/Mika3578/Envy/blob/9bae5633f74234defbc5f25c835463e01da09309/Envy/GGEP.cpp#L344-L364
[qa-ed2k]: https://github.com/Mika3578/Envy/blob/9bae5633f74234defbc5f25c835463e01da09309/Envy/NeighboursWithED2K.cpp#L181-L209
[qa-ed-send]: https://github.com/Mika3578/Envy/blob/9bae5633f74234defbc5f25c835463e01da09309/Envy/EDNeighbour.cpp#L105-L128

## Related

- [agents-and-automation.md](agents-and-automation.md)
- [AGENTS.md](../../AGENTS.md)
- Overnight local policy: `.cursor/rules/10-autonomous-overnight.mdc` (gitignored / local-only)
