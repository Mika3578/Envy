# Crash reporting (maintainers)

Status: #353 / D-020 (hybrid migration)
Last updated: 2026-12-16

ENVY uses **two crash backends** during the BugSplat migration:

| Platform | Backend | User workflow |
| --- | --- | --- |
| **x64** (primary) | **BugSplat** (v8.0.0 `/MT` static lib, out-of-process `BugSplatMonitor.exe`) | Native BugSplat crash dialog (Don't Send / Send Error Report); optional server symbolication when enabled |
| **Win32** (legacy Stage A) | **Crashpad** (vcpkg, local DB, upload off) | Unchanged next-launch TaskDialog from #90 |

Win32 keeps Crashpad until D-024 Stage C (#455) removes it together with the Win32 build. A BugSplat x86 backend (#466 / PR #468) is no longer planned under the 64-bit-only policy; native BugSplat on x64 is the intended single backend, subject to end-to-end validation (#353).

## x64 — BugSplat

```
Envy.exe (x64)
  └── BugSplatHost
         ├── BugSplat.lib (/MT)
         ├── BugSplatMonitor.exe
         ├── BugSplatWer.dll
         └── BugSplatRc.dll
                └── BugSplat backend (when database configured + user sends)
```

- SDK slice: `ThirdParty/BugSplat/` (`establish-bugsplat-sdk-trust.ps1` for baseline, `import-bugsplat-sdk.ps1` for copy-only import).
- **No** Crashpad on x64: root `vcpkg.json` lists `crashpad` only for `windows & x86`.
- Official builds may pass `/p:EnvyBugSplatDatabase=<name>` (database name is not a secret). Forks leave it empty to compile without uploading.
- BugSplat is constructed in `SetIdentity` with `BugSplat(database, L"Envy", productVersion)` where `productVersion` is the same `major.minor` string as `m_sVersion` / `Envy.exe` file version. CI symbol upload uses that file version, not `github.sha` (revision stays in `envy_revision`).
- `CrashReporter::ShowStartupPromptIfNeeded` on x64 never shows the legacy Crashpad TaskDialog; it may still prune old local Crashpad dumps from pre-BugSplat builds.
- When BugSplat is active, `BugSplatHost` installs global and per-thread CRT exception behavior (`CEnvyThread::InitInstance` on worker threads).
- When BugSplat is inactive, x64 installs a local unhandled exception filter and a SIGABRT handler after identity initialization. Debug builds also capture CRT assertions before the dialog, even with BugSplat active. The original dialog and SDK consent flow remain enabled.
- The first successful local capture per process goes to %LOCALAPPDATA%\\Envy\\CrashReports\\Envy-local-x64-*.dmp. The next launch offers local recovery and applies existing retention. No automatic upload occurs. An ignored assertion can therefore produce a report. In-process capture is best effort and may fail on fast-fail, stack exhaustion, lock contention or storage errors.
- Run `python tools/bugsplat-mt-probe/test_local_capture.py` in an x64 Visual Studio developer shell. The isolated Debug children use no database. They verify the exception and thread streams for an invalid map iterator, abort and an unhandled Windows exception. This does not test server delivery.

### Privacy (x64)

Do not attach registry exports, logs, share/download lists, torrent metadata, tracker passkeys, peer IPs, or screenshots by default. `BugSplatHost` sets small attributes only (version, revision, build type, arch, Windows version). Minidumps are **not** anonymous.

### WER

Some crash classes (fast-fail, stack overrun, etc.) require BugSplat WER registration (`BugSplatWer.dll` under `RuntimeExceptionHelperModules`). x64 installers register `{app}\BugSplatWer.dll` under that key when elevation allows. Missing WER registration must not block startup — some crash types will not be captured.

### Symbols

Trusted `develop` / `main` pushes may upload symbols via `.github/workflows/bugsplat-symbols.yml` when repository secrets `BUGSPLAT_CLIENT_ID` / `BUGSPLAT_CLIENT_SECRET` and variable `ENVY_BUGSPLAT_DATABASE` are set. The workflow maps those secrets to `SYMBOL_UPLOAD_CLIENT_ID` / `SYMBOL_UPLOAD_CLIENT_SECRET` for [symbol-upload v11](https://github.com/BugSplat-Git/symbol-upload/tree/v11.0.0) (OAuth via environment variables, not `-i`/`-s` argv). PRs and forks skip upload when secrets are absent.

## Win32 — Crashpad (unchanged)

Local-database behavior matches D-019 / #90 (Crashpad host, next-launch dialog, retention helpers in `CrashReportPolicy.h`).

- `CrashPadHost` + `crashpad_handler.exe` from vcpkg (`x86-windows-static`).
- `CopyCrashpadHandler.cmd` runs from `PreBuild.cmd` / post-build on Win32 only.
- Next-launch dialog and privacy helpers in `CrashReportPolicy.h` remain in use.

## Build

- x64: `scripts/bootstrap-vcpkg.cmd` restores manifest deps **without** Crashpad. Import BugSplat SDK into `ThirdParty/BugSplat` before building `Envy.vcxproj`.
- Win32: bootstrap `x86-windows-static` still requires `crashpad_handler.exe` in `vcpkg_installed`.

### Reproducible dependency probe (bugsplat-crashpad)

Official [BugSplat-Git/bugsplat-crashpad](https://github.com/BugSplat-Git/bugsplat-crashpad)
releases are public and pin-friendly, but they distribute **Crashpad** (`/MD`), not
the BugSplat SDK v8.0.0 **Native** `/MT` SDK. They cannot replace
`scripts/import-bugsplat-sdk.ps1` for #354 without a product/CRT migration and a
new architecture review. Evidence and pinned hashes:
`ThirdParty/BugSplat/README.md` (section *Why not bugsplat-crashpad*).

## Tests

- `tools/bugsplat-mt-probe/` — `/MT` + `/MTd` **link** gate against official `lib/mt` (no live crash or BugSplat database). `/MT` CRT classification is also covered by `scripts/import-bugsplat-sdk.selftest.ps1` (Lint build files).
- **Packaging:** Release x64 installers require all five staged retail CRT companions; Debug x64 installers require the six debug CRT/UCRT companions. Portable Release staging inspects the monitor with the shared resolver and fails when any required SDK/CRT file is missing. Win32 retains Crashpad. Output verification accepts explicit `-Configuration Release -Platform x64` for portable directories.
- **CI (x64 Release/Debug):** `verify-bugsplat-sdk-committed.ps1` (SHA-256 vs `SDK-HASHES.json` + Authenticode on committed PE files via `Test-BugSplatCommittedSdkTree`) and `verify-bugsplat-output-layout.ps1` (`BugSplatMonitor.exe` MSVC dependents next to `Envy.exe` via `dumpbin /dependents`; fails if the monitor, SDK companions, required CRT files, or `dumpbin` are missing). Post-build `CopyBugSplatRuntime.cmd` fail-closed copies monitor + `BugSplatWer.dll` + `BugSplatRc.dll` and MSVC redist when `dumpbin` reports dependents (`CopyBugSplatVcRuntime.ps1` + `EnvyVcTools.psm1`, `VCToolsInstallDir` from MSBuild). Self-test: `scripts/copy-bugsplat-vc-runtime.selftest.ps1` (Lint job). None of these drive a consent dialog or upload.
- `tools/crash-probe/` — disposable Crashpad probes (Win32 + comparison); BugSplat x64 end-to-end crash/upload remains a **manual** maintainer check with a disposable database (not in CI).
- `tests/test_crash_report_policy_smoke.cpp` — policy helpers (no live crash).

## Wire format

`Wire-format impact: none`
