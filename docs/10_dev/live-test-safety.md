# Live-test safety guardrails

Last updated: 2026-12-11.

A GUI launch of Envy registers COM servers, writes `HKCU\Software\Envy`,
`HKCR` / `HKCU\Software\Classes` and per-user data folders. An isolated data
folder does not prove the registry stayed untouched: plugin registration
(`CPlugins::Register` in `Envy/Plugins.cpp`) calls `DllInstall` /
`DllRegisterServer`, and the plugin `.rgs` scripts write the live
`HKCU\Software\Envy\Envy\Plugins\...` mappings and the COM
`InprocServer32` paths. Any live test must therefore assume the process can
reach the real user profile and must prove otherwise afterwards.

## Mandatory rules

1. Run Envy GUI sessions for validation only inside Windows Sandbox or a
   virtual machine with a checkpoint taken before the run. A host run on a
   machine that holds a real Envy installation needs an explicit maintainer
   decision and the guard below.
2. Never run a validation GUI session against the maintainer's personal
   Windows profile without the snapshot/compare guard, and never as an agent
   default.
3. Take the guard snapshot immediately before the launch and compare
   immediately after the process exits:
   ```powershell
   .\scripts\live-test-safety-guard.ps1 -Action CheckIsolation
   .\scripts\live-test-safety-guard.ps1 -Action Snapshot -SnapshotDir $env:TEMP\envy-guard
   # launch Envy, exercise the scenario, close it
   .\scripts\live-test-safety-guard.ps1 -Action Compare  -SnapshotDir $env:TEMP\envy-guard
   ```
   Exit code 0 is PASS, 1 is FAIL (drift or guard error), 3 is BLOCKED
   (isolation unproven; the snapshot refuses to run).
4. Fail closed: a missing snapshot, a guard error, unreadable state, or any
   drift in a guarded key or data directory makes the run FAIL. Only changes
   under `HKCU\Software\Envy\Isolated` are reported as information.
5. On FAIL, stop further GUI launches, keep `compare-report.txt` and the
   `restore-*.reg` exports as evidence, and let the maintainer decide the
   restore. Inside a VM, revert the checkpoint instead of editing the
   registry. The guard never restores automatically.
6. Record the comparison result together with the tested HEAD and artifact
   hash in the PR runtime evidence. A successful snapshot leaves the
   comparison status at NOT_RUN. Only a completed unchanged comparison
   records PASS. Keep the snapshot directory and restore exports private.
   Share only the sanitized `guard-result.json` when needed. It records
   the action, status, exit code and a short verdict without profile paths.
   If a snapshot predates process observation, capture a new one before the
   next test.

## What the guard watches

- `HKCU\Software\Envy` (whole tree, including the live
  `Software\Envy\Envy\Plugins` mappings).
- `HKCU\Software\Classes`, `HKCU\Software\Classes\VirtualStore`,
  `HKLM\Software\Classes` entries that mention Envy, Shareaza, or a bundled
  plugin DLL; `HKCU\Software\Classes\CLSID`, `HKLM\Software\Classes\CLSID`,
  and the WOW6432Node view for plugin `InprocServer32` paths. Both the
  32-bit and 64-bit registry views are captured, independently of the
  bitness of the PowerShell process.
- `HKLM\Software\Envy`, `HKLM\Software\WOW6432Node\Envy`, and the per-user
  and per-machine `Run` values that mention Envy.
- `%APPDATA%\Envy`, `%LOCALAPPDATA%\Envy`, `Documents\Envy Downloads`,
  the Windows Downloads known folder under `Envy` and `Envy Downloads`
  (including a redirected Downloads location), plus any `-ExtraPath`
  (for example the install directory).
- Envy process IDs and executable paths before and after the test.

The self-test `scripts/live-test-safety-guard.selftest.ps1` runs on Linux
with the mocked state path and replays the plugin-mapping rewrite pattern.

The x64 Release job runs `scripts/live-test-safety-guard.windows-live.ps1`
on the GitHub-hosted Windows runner. That check reads and writes only the
runner HKCU profile. It refuses to start outside a GitHub-hosted Windows
runner. Snapshot output stays in the runner temporary directory and is not
uploaded.

## Product-side requirements for isolated profiles

An isolated-profile mode is safe only when it also contains plugin and COM
registration. Until that is verified on Windows with this guard, treat an
isolated-profile launch as able to modify the live profile.
- Plugin registration must write only under the isolated registry root, or be
  skipped entirely while an isolated profile is active.
- Plugin `.rgs` scripts and `SHSetValue` calls that hardcode
  `Software\Envy\Envy\Plugins\...` must resolve through the active root.
- COM self-registration must not repoint `InprocServer32` of a CLSID that the
  installed product uses; per-user registration under the isolated root, or
  skipping registration and loading the DLL by path, keeps the host intact.
- The isolated mode must refuse to start when it cannot guarantee these
  conditions.
