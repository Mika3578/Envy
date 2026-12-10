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

## Related

- [agents-and-automation.md](agents-and-automation.md)
- [AGENTS.md](../../AGENTS.md)
- Overnight local policy: `.cursor/rules/10-autonomous-overnight.mdc` (gitignored / local-only)
