---
name: envy-windows-smoke
description: >-
  Run or interpret Envy Windows startup smoke (scripts/test/startup-smoke.ps1),
  evidence artifacts, and provenance fields on Release CI. Use for smoke
  failures, local smoke validation, or PR #645-style CI tooling.
---

# Envy Windows startup smoke

Canonical engine: `scripts/test/startup-smoke.ps1`. Wired from `.github/actions/windows-msbuild/action.yml` on Release when tests run (advisory `continue-on-error` until promoted). Policy text: `docs/10_dev/agents-and-automation.md`.

## Scenarios

| Scenario | Flag | Intent |
| --- | --- | --- |
| Fresh | (default) | Start → responsive → `WM_CLOSE` → restart; deny-by-default network |
| Legacy update | `-Scenario legacy-update-profile` | `UpdateCheck=1` forced off; no update hosts |
| Private LSD | `-Scenario private-torrent-lsd` | Private torrent ignores loopback LSD; public control connects |

## Local invocation (portable tree)

```powershell
pwsh -NoProfile -File scripts/test/startup-smoke.ps1 `
  -PortableDir <path-to-staged-portable> `
  -Platform x64 `
  -ReportPath "$env:TEMP/startup-smoke.json"
```

Refuse to run against a real `HKCU\Software\Envy` or `%APPDATA%\Envy` profile. Do not invent product test modes.

## Evidence

- Reports: `startup-smoke.json`, `startup-smoke-legacy-update.json`, `startup-smoke-private-lsd.json`
- Artifact name pattern: `startup-smoke-evidence-<platform>-Release`
- Provenance records toolset, MSVC tools, EnvyTests totals, smoke outcomes, and binds to portable `Envy.exe` SHA-256 when the tree includes that bind.

## Agent rules

- Prefer reading failing JSON + Envy debug log over re-running full MSBuild when diagnosing.
- Network proof is deny-by-default; do not weaken forbidden-host or off-loopback gates without an explicit PR purpose.
- Follow-ups (blocking smoke, installer smoke, Win32 DLL helper) stay out of drive-by fixes unless requested.
