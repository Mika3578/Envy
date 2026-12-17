# AGENTS.md — Envy (canonical AI rules)

Single source of truth for assistants. Tool adapters stay thin pointers here.
Detail: `docs/DECISIONS.md`, `docs/DEVELOPMENT_PLAN.md`, `docs/10_dev/`,
`docs/30_protocols/`, `.github/skills/`. Nested: `Envy/AGENTS.md`,
`HashLib/AGENTS.md`, `tests/AGENTS.md`.

**Stack:** Windows 10 1809+ MFC/ATL C++ client; VS 2026 / toolset **v145**;
x64 primary. AGPL-3.0-or-later. `develop` is the integration branch (squash-only).

## Build & test

```cmd
msbuild "Visual Studio\Envy.sln" /m /p:Configuration=Release /p:Platform=x64 ^
 /p:PlatformToolset=v145 /p:WindowsTargetPlatformVersion=10.0
```

HashLib: build/run `HashLib\HashTest\HashTest.vcxproj` (Release|x64).
Windows tests: `tests/EnvyTests.vcxproj` via the solution. Portable/CMake slice
when present: `cmake -B build -DBUILD_TESTS=ON && cmake --build build && ctest --test-dir build`.
Full MFC app authority remains `Visual Studio/Envy.sln` (see D-015).

Local agent workspace (gitignored): `pwsh ./scripts/setup-local-workspace.ps1`.

## Always / Ask / Never

| Always | Ask | Never |
| --- | --- | --- |
| English for commits, PRs, docs, comments, errors | New `vcpkg.json` deps; major architecture | Edit C++ for tooling/docs-only tasks you were not assigned |
| Branch `type/short-kebab-summary` from `origin/develop` | Destructive data ops; secret create/rotate | `cursor/`/`claude/`/… tool branch prefixes |
| Draft PR; treat review threads; keep gates green | Merge / Ready / `stage:live-test` | Push/force-push to `develop`/`main`/`legacy` |
| Match surrounding style; cite `file:line` | Mass retarget / CMake-as-full-app authority | XP/`v141_xp`/`_ATL_XP_TARGETING`/`_WIN32_WINNT<0x0A00` |
| Prefer smallest compatible change + evidence | Privileged governance weakening | Skip hooks; disable/skip required quality gates |
| Human noreply git identity; no AI `Co-authored-by` | Closing stale PRs | Hand-edit third-party trees (`Services/…`, listed Plugins, HashLib upstream) |
| Live GitHub ruleset wins when docs disagree | | Bypass protections; invent repo/CI state |

## Hard constraints (compressed)

1. **Language:** English artifacts; reply in the user’s chat language.
2. **No XP / legacy OS targeting.** Feature-detect, do not version-gate on old OS.
3. **Third-party read-only** unless a deliberate upgrade PR (vcpkg/replacement).
4. **No PluginWizard build retargets.** No file-scope `using namespace std;`. Prefer `noexcept` over `throw()`; no `register`.
5. **No GPL-2.0/GPL-3.0 deps** (AGPL-3.0 OK). No bulk clang-format of existing files.
6. **Branches:** `feat/` `fix/` `docs/` `refactor/` `perf/` `test/` `build/` `ci/` `chore/` `hotfix/` `security/` + short kebab summary.
7. **Merge gate:** Assistants may draft/fix CI/treat reviews. **Only the maintainer** marks Ready, applies `stage:live-test`, and squash-merges with a curated **Squash Commit Summary**. Do not enable squash auto-merge when the squash body must be curated (`BLANK` default). Do not approve, dismiss reviews, or request Copilot/any review product while **Draft**. Privileged paths (`AGENTS.md`, `.github/copilot-instructions.md`, `.github/skills/**`, settings/workflows/rulesets, gate scripts) need maintainer human review — never weaken required checks or self-approval bans here.
8. **Quality gates** are policy. High-risk protocol/crypto/auth/threading/memory needs tests or reference evidence. Authorship/privacy: `docs/10_dev/agents-and-automation.md`.
9. **EnvyCore (new APIs only):** no MFC/Win32 in portable surfaces when an abstraction exists (D-012…D-015).

## Local references (protocol comparison only)

Consult `.local/references/` **only** when the prompt asks for a protocol /
interop comparison. **Never** modify those cloned repos. Prefer the registry
and sync helper: `docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md`,
`tools/references/`. Optional private research (`.local/research/` /
`ENVY_RESEARCH_ROOT`) is discovery-only — never commit or feed CI.

## Preflight & workflow

Before editing: read this file + linked status/plan/protocol docs; inspect live
`develop`/open PRs; classify overlap; for protocols prefer spec → docs →
maintained impl → Envy reference order. Run **anti-4D** / **survey-before-add**
and use **Evidence @ SHA** when claiming runtime/interop proof:
`docs/10_dev/ai-coding-guide.md`, `.github/skills/agent-workflow/SKILL.md`.

Then: work on a feature branch → draft PR (template) → watch required checks
(`gh pr checks … --required --watch`) → treat threads → maintainer Ready/merge.
Session notes: `.local/DEV_TRACKER.md` (gitignored). Strategy: `docs/DEVELOPMENT_PLAN.md`.

## Style pointers

Global: tabs/Allman/Hungarian in MFC areas — see nested `AGENTS.md`. Do not
claim Linux/macOS product support without compile+CI evidence.
