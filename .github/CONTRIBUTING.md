# Contributing to Envy

Thanks for your interest in improving Envy. This file describes the
ground rules for contributing code, translations, skins, or docs.

## License agreement

Envy is licensed under **AGPL-3.0-or-later**. Some visual resources and
the `LibGFL` library carry additional CC-BY-NC-SA terms (see `ReadMe.txt`).
By submitting a pull request you confirm that your contribution can be
distributed under those terms.

## Quick start

1. Install **Visual Studio 2026 v18.0+** (Community is fine) with:
   - Workload "Desktop development with C++"
   - Components "MFC for v145", "ATL for v145", "C++ Spectre-mitigated libs (v145)"
   - "C++ CMake tools for Windows"
   - "Windows 10/11 SDK (latest)"
2. Clone, bootstrap vcpkg **and restore the root manifest**:
   ```
   git clone https://github.com/mika3578/envy.git
   cd envy
   git clone https://github.com/microsoft/vcpkg.git
   .\vcpkg\bootstrap-vcpkg.bat -disableMetrics
   .\scripts\bootstrap-vcpkg.cmd
   ```
   `-Triplet x86-windows-static` targets Win32; `-All` covers both
   platforms. See `docs/10_dev/build.md` for details and troubleshooting.
3. Open `Visual Studio\Envy.sln` and build (Ctrl+Shift+B).

If you migrated from VS 2017/2019: run `Visual Studio\SetVS2026.bat` once
to retarget every project to v145.

## Branch model

- `main` - stable, releases tagged `v*` from here.
- `develop` - integration branch (default).
- `legacy` - frozen pre-modernization snapshot for historical builds.
- Feature branches: `type/short-kebab-summary` only (`feat/`, `fix/`,
  `docs/`, `ci/`, …). See `AGENTS.md` (*Always*). **Never** tool/agent
  prefixes (`claude/`, `cursor/`, `copilot/`, …) — including AI/Cloud Agent
  runs.

## Git workflow (linear history)

`develop` keeps a **linear history**: squash merge is the only merge method
onto `develop` (Protect develop ruleset), merge commits and force pushes are
blocked, and the squash title defaults to the PR title with a blank auto-fill
body — the concise technical squash body is prepared in the PR's **Squash
Commit Summary** section (see `.github/pull_request_template.md` and the
`.agents/skills/envy-pr-workflow/SKILL.md` procedure). Rebase merge stays
enabled globally for other branches.

Configure fast-forward-only pulls and sync with:

```bash
git config pull.ff only
git fetch origin
git checkout develop
git pull --ff-only origin develop
```

If `git pull --ff-only` fails, your local `develop` has diverged: with a
**clean working tree** (`git reset --hard` discards uncommitted changes),
reset it to the remote:

```bash
git fetch origin
git checkout develop
git reset --hard origin/develop
```

Never commit directly on `develop`; always use a feature branch and PR.

## Pull requests, squash merges, and commit messages

- Open PRs against `develop`; use squash merge only (Protect develop).
- **PR title** → squash commit title (`type(scope): short description`,
  English, no tool/agent names).
- **PR description** → detailed review context (problem, changes, validation,
  risks, docs, issues). It is not pasted wholesale into `develop` history.
- **Squash commit body** → required concise technical summary at merge (issue
  line plus a few bullets). Prepare it in the PR template **Squash Commit
  Summary** section for copy/paste into GitHub's Extended description field.
- Use `Fixes #n` / `Closes #n` only when the merge fully resolves the issue;
  otherwise `Related to #n`. Prefer `#n` for same-repo references.

## Authorship, privacy, and comments

See `AGENTS.md` (*Never*). In short: no assistant `Co-authored-by`, no
`Generated with` signatures in commits or contributor PR text, no personal
emails in repository content, technical PR titles (`type(scope): …`), and
source comments that explain the software—not the review process. Bot
comments and auto-generated PR summaries on GitHub are fine.

```bash
./scripts/configure-git-noreply.sh
git config user.useConfigOnly true
```

### Feature branch workflow (before opening or updating a PR)

```bash
git fetch origin
git checkout your-feature-branch
git merge origin/develop
git push
```

Merge `develop` into the branch instead of rebasing it: the squash merge keeps
`develop` linear, and a plain push never overwrites someone else's work.
Force pushes are not part of the workflow.

### Protected branch policy (`Protect develop`)

Before a pull request can merge into `develop`, **all** of the following must
hold. They are enforced by the live GitHub ruleset unless marked as project
policy:

1. The PR is **not a draft**.
2. **Approving reviews:** one `APPROVED` review from a reviewer other than
   the PR author (committed target; read the live value with
   `gh api repos/Mika3578/Envy/rules/branches/develop`). Who can give it,
   and the maintainer's review and squash merge as the human gate on
   governance PRs: `docs/10_dev/pr-workflow.md` (*Who approves*). AI reviews
   are advisory and requested on
   demand (`.agents/skills/envy-review-requests/SKILL.md`); an approval
   assessment or bot comment is never an approval.
3. Stale approvals are **dismissed on new pushes**.
4. **All review conversations / threads are resolved**.
5. There is no outstanding **CHANGES_REQUESTED** review.
6. All **required status checks** are green and the branch is **up to date**
   with `develop` (strict checks).
7. Merge method on `develop` is **squash** only; history stays **linear**;
   force pushes are blocked. Branch commits are not required to be signed.
8. **No bypass actors** — do not use admin merge, `--admin`, or a PAT to
   override the ruleset.

The declarative template in `.github/settings.yml` mirrors the Probot-capable
subset of this policy. Ruleset-only knobs (thread resolution, squash-only on
`develop`, signed commits, code scanning, block force pushes) are documented
there and must match the live ruleset. Global `allow_rebase_merge` may stay
enabled for other branches; Protect develop still forces squash-only.

## Pull request checklist

- [ ] Builds Release x64 and Release Win32 with toolset v145.
- [ ] No new compiler warnings (use the CI build log).
- [ ] CodeQL passes without new HIGH/CRITICAL findings.
- [ ] Live Protect develop currently requires **0** approving reviews.
      A Sourcery automatic approval is not an independent review. Governance
      changes still need the maintainer's review of the final diff; all
      review threads are resolved.
- [ ] If you touched anything in `Services/` or `Plugins/`, ping a
      CODEOWNER for review.
- [ ] If you bumped a vcpkg dependency, note the version delta in the
      PR description.
- [ ] Translations stay in sync with the keys in `Envy.exe`
      (run `Languages\Tools\extract.bat`).

## Coding style

The codebase predates modern C++ conventions; please match the surrounding
code rather than introducing a new style island:

- Tabs for indentation, width 4.
- Allman braces (`{` on its own line).
- Hungarian-ish notation (`m_`, `p`, `n`, `b`, `str`).
- Prefer `CString` / `CAtlList` over `std::string` / `std::list` inside MFC code.
- Use `noexcept`, not `throw()`.
- Avoid `using namespace std;` at file scope.
- New code SHOULD compile with `/std:c++20`; legacy plugins may stay on
  `/std:c++17`.

`.clang-format` is provided for advisory checks. It is intentionally
conservative - do not bulk-reformat existing files.

## Reporting bugs

Use the bug report issue template. If ENVY created a crash report, copy the
sanitized `.txt` from `%LOCALAPPDATA%\Envy\CrashReports\`. Attach the `.dmp`
only if you choose to share it (minidumps can contain private memory).
See `docs/50_user/crash-reports.md`.

For which channel to use (issues vs Discussions vs security advisories),
see [SUPPORT.md](./SUPPORT.md). Do not contact maintainers by personal email.

## Security

See `.github/SECURITY.md`. Never open public issues for security bugs.
