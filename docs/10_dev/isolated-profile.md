# Isolated profile switch (`/profile`)

## Purpose

`Envy.exe /profile <dir>` (also `-profile <dir>` or `-profile=<dir>`) starts
Envy with a throwaway profile so a maintainer or agent can exercise the real
Windows UI without mutating the live user profile:

- Files: `%AppData%\Envy` (and the install-local `UserPath` / download trees
  that a normal session would use) stay untouched. All session data is written
  under `<dir>` (`Data\`, `Incomplete\`, `Downloads\`, `Collections\`, …).
- Settings hive: `HKCU\Software\Envy\Envy` stays untouched. Settings,
  window placements, plugin enablement stored through `CRegistry` / MFC
  `GetProfile*` go to `HKCU\Software\Envy\Isolated\<id>` where `<id>` is a
  stable hash of the absolute profile path.

When the switch is absent, startup path and registry behaviour is unchanged.

Live-test operator rules and the registry guard script live in
`docs/10_dev/live-test-safety.md` (PR #663). Product expectations for `/profile`
are summarized under **Live-test guardrails** below.

A missing or overlong profile path stops startup. Registration commands
(`-regserver` and `-unregserver`) cannot be combined with `/profile`.
When combined with `/profile`, `-noskin` resets settings in the isolated
registry key after the profile's instance check.

## Maintainer check

1. Snapshot or note the live `HKCU\Software\Envy\Envy` values you care about
   and the contents of `%AppData%\Envy` (if present).
2. Launch a build with a fresh directory, for example:

   ```text
   Envy.exe /profile "%TEMP%\EnvyIsolatedSmoke" -nowarn -nosplash
   ```

3. Use the UI briefly (open Settings, let First-Run defaults settle), then exit.
4. Confirm:
   - Files appeared only under `%TEMP%\EnvyIsolatedSmoke\…`
   - `HKCU\Software\Envy\Envy` is unchanged
   - A sibling key `HKCU\Software\Envy\Isolated\<id>` may exist and can be
     deleted after the smoke run
5. Repeat with `-noskin` and verify that the live skin, settings, and window
   placement registry keys still match the snapshot. Try `-profile=` and
   `/profile <dir> -unregserver` and confirm that startup stops before making
   changes to the live profile or COM registrations.

Windows MSBuild / EnvyTests evidence belongs on the current PR head (see the
PR Validation section). The steps above are the maintainer live check after
`stage:live-test`.

## Limits (writes that still escape)

Isolated mode redirects the **Envy settings hive** and **user data folders**.
It deliberately does **not** claim a full process sandbox. Remaining touches:

| Area | Behaviour under `/profile` |
| --- | --- |
| `HKCU\Software\Envy\Envy` | Not read/written by first-party settings paths |
| `%AppData%\Envy` / forced download trees | Redirected under `<dir>` |
| Shell protocol / Magnet / `.torrent` associations | Skipped (`CEnvyURL::Register`) |
| `HKCU\…\Run` autostart value `Envy` | Skipped (`CheckStartup` / `SetStartup`) |
| MFC OLE type-library / class factory registration | Skipped for isolated sessions |
| Shared DDE service name `Envy` | Skipped (`DDEServer.Create`); live shell URL routing stays on the live process |
| Main window class | Uses `EnvyMainWndIsolated` so live `FindWindow(EnvyMainWnd)` cannot activate an isolated session |
| Plugin `DllRegisterServer` / `.exe /RegServer` at startup | Skipped (`CPlugins::Register`); many `.rgs` files still hardcode `HKCU\Software\Envy\Envy` and **HKCR** |
| Crash dumps under `%LOCALAPPDATA%\Envy\CrashReports\` | Still use the shared Crashpad location (not `%AppData%\Envy`) |
| Read-only probes of Explorer shell folders, HKCR icons, eMule/aMule import paths | Still read the real machine (no writes) |

First-run isolated sessions may lack optional plugins until the maintainer registers plugins once on a live profile. That is preferable to mutating the live hive or **HKCR** during throwaway validation.

If a future change needs crash dumps or plugin installs fully confined as well,
extend the switch in a dedicated PR rather than silently claiming a stronger
sandbox here.

## Live-test guardrails (ENVY-005 / PR #663)

| Guardrail | Implementation on this branch |
| --- | --- |
| `CPlugins::Register` writes only under the isolated root or skips | **Skip** when `/profile` is active (`IsolatedProfileSkipsPluginDllRegistration`, `Plugins.cpp`, startup block in `Envy.cpp`). No `DllRegisterServer` / `/RegServer` runs. |
| `DocReader.rgs` / GFL `SHSetValue` use the active registry root | **Not rewritten** in plugin sources (`.rgs` and `SHSetValue` still hardcode `Software\Envy\Envy` for non-isolated installs). Those paths run only inside plugin `DllRegisterServer`, which is **not called** while isolated. Redirecting `.rgs` or teaching plugins `CRegistry::GetRoot()` belongs in a follow-up if isolated *registration* is ever required. |
| COM registration must not repoint installed `InprocServer32` | Satisfied by skipping plugin COM registration (no HKCR writes from plugins during isolated sessions). |
| Refuse `/profile` when guarantees are missing | `IsolatedProfileMeetsLiveTestGuardrails` after hive retarget; startup aborts with a message if the isolated root or skip policy is wrong. |

## Tests

Path-resolution decisions live in `Envy/IsolatedProfilePolicy.h` (MFC-free)
and are covered by `tests/modules/test_isolated_profile_policy.cpp` inside
EnvyTests (switch absent, absolute and relative paths, directory creation
failure, and missing or overlong paths).
