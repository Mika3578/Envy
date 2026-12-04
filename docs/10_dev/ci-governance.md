# CI governance — required checks and evolution

**Last Updated:** 2026-12-04  
**Canonical for:** Protect develop required status contexts, advisory CI checks,
promotion criteria, and the CI evolution roadmap pointer.  
**Do not** duplicate this policy into root `AGENTS.md`; load this document on
demand. Live GitHub ruleset `Protect develop` (`16457466`) remains authoritative
until a maintainer applies a matching ruleset patch.

## Maintainer-retained required status contexts (nine)

These nine native check contexts are the **desired** merge blockers for
`develop`. They belong in `.github/rulesets/protect-develop.desired.json` and
the declarative list in `.github/settings.yml`. Do not rename them without a
coordinated ruleset update.

| # | Context | Workflow / source | Notes |
| --- | --- | --- | --- |
| 1 | `Build x64 Release` | `build.yml` | Draft may emit an explicit DEFERRED ubuntu no-op; Ready / `stage:live-test` run real Windows + EnvyTests. A deferred green check is **not** a Windows build. |
| 2 | `Build Win32 Release` | `build.yml` | Same Draft deferral semantics as x64. Retained for Stage A (D-024); retirement tracked under #454 / #455. |
| 3 | `Lint build files` | `build.yml` | Includes repository self-tests. |
| 4 | `Vcpkg manifest sanity` | `dependency-review.yml` | Always emitted for PRs targeting `develop` / `main` / `master`. |
| 5 | `Format Check` | `code-quality.yml` | Blocking `clang-format-diff-18` on changed hunks. |
| 6 | `secret-scan` | `security.yml` | Gitleaks-backed secret scan. **Do not** add a second required Gitleaks status context. |
| 7 | `Analyze (c-cpp)` | `codeql.yml` | PR `build-mode: none`; fuller traced builds on `develop` / schedule. |
| 8 | `SonarCloud Code Analysis` | SonarCloud App (`integration_id` 12526) | Remains required until a separately reviewed migration retires it. |
| 9 | `Dependency review` | `dependency-review.yml` | License / dependency gate on every PR to protected bases. |

Integration IDs for ruleset edits: Actions `15368`, SonarCloud `12526`. Do not
require the duplicate GHAS gitleaks status name; Code Scanning already consumes
Gitleaks alerts via the ruleset `code_scanning` rule.

### Explicitly non-required (advisory or local)

| Check / control | Role |
| --- | --- |
| `authorship-hygiene` | Runs on PRs for privacy/provenance. **Must stay non-required** on Protect develop. FAIL still fails the job; it must not be a ruleset merge blocker. |
| AI promotional signatures (`Generated with …`, AI `Co-authored-by`) | Scanner **WARN** only. Do **not** promote to a required merge check. |
| Documentation Check, clang-tidy/reviewdog, cppcheck, CodeRabbit, Bugbot | Advisory. |
| Local GitHub noreply + commit-msg allowlist hooks | Privacy prevention on configured clones (`scripts/configure-git-noreply.sh`); complement CI, do not replace it. |

### Live vs desired drift (record, do not auto-apply)

As of 2026-12-04, live Protect develop still lists **`authorship-hygiene`**
among required contexts (ten contexts) and reports
`required_approving_review_count: 0` while desired policy keeps **one**
independent approval and the **nine** contexts above. Agents must:

1. Update versioned desired/settings/docs in a reviewed PR.
2. Leave the live ruleset untouched until the maintainer applies the patch.
3. Report drift with `.github/scripts/audit-ruleset.py` (read-only).

Issue tracker: [#93](https://github.com/Mika3578/Envy/issues/93).

## Draft deferral is not compile success

Cheap Draft PRs may emit successful `Build x64 Release` / `Build Win32 Release`
contexts that only certify scheduling. Job summaries must say DEFERRED. Never
treat a deferred or skipped Windows job as evidence of a successful MSVC build,
EnvyTests run, or live-test attestation. Ready and `stage:live-test` always run
the real Windows Release builds.

## Conditions to promote a check to required

Any **new** required status context needs a governance review and must satisfy
**all** of the following before a maintainer patches Protect develop:

1. **Demonstrated benefit** — catches defects or policy violations that existing
   required checks miss, with concrete examples.
2. **Deterministic and reproducible** — same inputs yield the same conclusion;
   no flaky timers, quota races, or non-hermetic network dependence for the
   gate itself.
3. **Low false-positive rate** — measured during an advisory window; noisy
   checks stay advisory.
4. **Fork-compatible** — pull requests from forks still receive a conclusive
   status (pass, fail, or explicit inapplicable) without requiring secrets the
   fork cannot use.
5. **Reliable status emission** — the context appears on every applicable PR to
   `develop`; path filters must not leave the check Pending forever.
6. **No duplication** — do not require a second name for the same tool (for
   example a standalone Gitleaks context beside `secret-scan` / Code Scanning).
7. **Acceptable CI cost** — measured runner minutes and wall time vs benefit.
8. **Non-blocking experiment first** — ship advisory or non-required long enough
   to collect failure-mode evidence on real PRs.
9. **Governance review** — privileged-path PR + maintainer ruleset patch; never
   silent live edits from automation.

Do **not** promote:

- AI promotional-signature warnings.
- Deferred/no-op build emitters as if they were real builds.
- Interop harnesses that need operator-provided peers or paid runners until they
  are deterministic in CI (#160, #507, #508).
- Platform jobs that cannot yet compile (#161 / portability).

## CI evolution roadmap (implementation later)

Strategic sequencing lives in `docs/DEVELOPMENT_PLAN.md` under
**CI evolution roadmap**. Track existing issues only — do not open duplicates:

| Track | Issues |
| --- | --- |
| Progressive fuzzing | #229 |
| ASan / UBSan where targets allow | #229 (with #91 portable seam) |
| Parser / protocol regression tests | #91 |
| ED2K/Kad, G1/G2, BitTorrent, NMDC interop | #160, #162, #507, #508 |
| MFC-independent portable tests | #91, #161 |
| Retire `Build Win32 Release` after x64 migration | #454 then #455 (D-024) |
| Progressive Linux x64 / macOS ARM64 CI | #161, D-012 / D-015 / PORTABILITY_PLAN |

Related automation (merge-readiness verifier, not a build gate): #506.

## Related documents

- `docs/10_dev/agents-and-automation.md` — staged PR CI, authorship policy detail
- `docs/10_dev/devsecops-envy.md` — stack map and Copilot/review settings
- `docs/10_dev/pr-workflow.md` — Draft / live-test / Ready and correction limits
- `docs/DECISIONS.md` — D-022 (merge policy), D-024 (64-bit), D-025 (this gate set)
- `.github/rulesets/protect-develop.desired.json` — auditable desired ruleset
- `.github/scripts/audit-ruleset.py` — live vs desired drift report
