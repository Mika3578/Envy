# Private research workspace helpers

Status: active  
Last updated: 2026-12-16  
Scope: Tracked PowerShell tooling for the **gitignored** research tree.

## What this is

Maintainers and agents may keep private comparative research under:

| Location | When |
| --- | --- |
| `<repo>/.local/research/` | Default (covered by `/.local/` in `.gitignore`) |
| `$ENVY_RESEARCH_ROOT` | Dual-PC / handoff override (absolute path) |

These scripts **set up**, **report status**, **acquire** clones from a private
`SOURCES.json`, and **export / import** archives for dual-PC transfer.

They do **not**:

- hard-code a client list (read only private `SOURCES.json`)
- commit private notes, clones, or absolute machine paths
- replace `tools/references/sync-references.ps1` (that helper uses the tracked
  protocol registry under `Examples/References/`)

`-Export` defaults to metadata only (no `repositories/` clones / `.git`). Pass
`-IncludeRepositories` when a dual-PC handoff must carry clones. `-Import`
fail-closes on zip-slip (`..` / absolute / UNC entry paths) and enforces
entry-count and uncompressed-size caps before extracting into the research root.

## Commands

From the repository root (PowerShell 7+):

```powershell
./scripts/research/research-workspace.ps1 -Setup
./scripts/research/research-workspace.ps1 -Status
./scripts/research/research-workspace.ps1 -Acquire -All
./scripts/research/research-workspace.ps1 -Export -ArchivePath "$HOME/envy-research.zip"
./scripts/research/research-workspace.ps1 -Import -ArchivePath "$HOME/envy-research.zip" -Force
```

`~` / `$HOME` are expanded; relative paths resolve against PowerShell's current location.

Self-test (synthetic temp tree; no network clients):

```powershell
./scripts/research/research-workspace.selftest.ps1
```

## Private `SOURCES.json`

Created empty by `-Setup`. Operators add entries locally, for example:

```json
{
  "schemaVersion": 1,
  "notes": "Private pins — do not commit",
  "repositories": [
    {
      "id": "my-study-clone",
      "url": "https://example.com/org/repo.git",
      "ref": "main",
      "sha": null,
      "acquireDefault": true
    }
  ]
}
```

`-Acquire` without `-All` / `-Id` clones only `acquireDefault: true` rows.

## Related

- Protocol reference clones (tracked catalog): `tools/references/`
- Agent discovery policy (when merged): `docs/10_dev/ai-coding-guide.md`
