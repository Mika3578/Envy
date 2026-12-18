#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Create the gitignored local agent workspace under .local/ (idempotent).

.DESCRIPTION
  Ensures session-tracking, prompt, reference, capture, and scratchpad folders
  exist. Does not clone reference clients (see .local/references/README.md) and
  does not touch private research tooling under scripts/research/.

  Safe to re-run: existing files are left unchanged; missing paths are created.

.EXAMPLE
  pwsh ./scripts/setup-local-workspace.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-RepoRoot {
	$fromGit = git rev-parse --show-toplevel 2>$null
	if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($fromGit)) {
		return $fromGit.Trim()
	}
	# Fall back to parent of scripts/ when git is unavailable.
	$scriptsDir = $PSScriptRoot
	if ([string]::IsNullOrWhiteSpace($scriptsDir)) {
		throw 'Unable to resolve repository root (no git, empty $PSScriptRoot).'
	}
	return (Resolve-Path (Join-Path $scriptsDir '..')).Path
}

function Ensure-Directory {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Path
	)
	if (Test-Path -LiteralPath $Path) {
		if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
			throw "Refusing to replace non-directory path: $Path"
		}
		Write-Host "OK  directory exists: $Path"
		return
	}
	New-Item -ItemType Directory -Path $Path -Force | Out-Null
	Write-Host "Created directory: $Path"
}

function Ensure-File {
	param(
		[Parameter(Mandatory = $true)]
		[string]$Path,
		[Parameter(Mandatory = $true)]
		[string]$Content
	)
	if (Test-Path -LiteralPath $Path) {
		if (Test-Path -LiteralPath $Path -PathType Container) {
			throw "Refusing to write file over directory: $Path"
		}
		Write-Host "OK  file exists (unchanged): $Path"
		return
	}
	$parent = Split-Path -Parent $Path
	if (-not [string]::IsNullOrWhiteSpace($parent)) {
		Ensure-Directory -Path $parent
	}
	# UTF-8 without BOM for cross-tool readability.
	[System.IO.File]::WriteAllText($Path, $Content)
	Write-Host "Created file: $Path"
}

$repoRoot = Get-RepoRoot
Set-Location -LiteralPath $repoRoot

$localRoot = Join-Path $repoRoot '.local'
$trackerPath = Join-Path $localRoot 'DEV_TRACKER.md'
$promptsDir = Join-Path $localRoot 'prompts'
$referencesDir = Join-Path $localRoot 'references'
$referencesReadme = Join-Path $referencesDir 'README.md'
$capturesDir = Join-Path $localRoot 'captures'
$scratchpadDir = Join-Path $localRoot 'scratchpad'

$trackerTemplate = @'
# DEV_TRACKER (local, gitignored)

Session notes for agent/human work. Do not commit this file.

## Current focus
-

## In progress
-

## Blockers
-

## Done (this session)
-

## Next
-
'@

$referencesReadmeContent = @'
# Local protocol reference clones (gitignored)

This directory is for **optional** shallow clones used only when a prompt asks
for a protocol or interoperability comparison. Do **not** modify these trees.
Do **not** add them to Envy git history.

Canonical registry (URLs, roles, restrictions):
`docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md`

Preferred tracked sync helper for the Examples/References layout:
`tools/references/sync-references.ps1` (see `tools/references/README.md`).

Private research clones with a local SOURCES.json belong under
`.local/research/` (or `ENVY_RESEARCH_ROOT`) via `scripts/research/` when that
tooling is present — not here.

## Suggested shallow clones (from the registry)

Run from the repository root after `pwsh ./scripts/setup-local-workspace.ps1`.

```powershell
# libtorrent (BitTorrent engine reference after BEPs)
git clone --depth 1 https://github.com/arvidn/libtorrent.git .local/references/libtorrent

# aMule (ED2K/Kad interoperability; canonical org amule-org)
git clone --depth 1 https://github.com/amule-org/amule.git .local/references/amule

# eMule Qt (architecture / daemon-IPC / REST ideas — not ED2K wire authority)
git clone --depth 1 https://github.com/ModderMule/emule-qt.git .local/references/emule-qt

# aria2-next (multi-protocol engine/API reference; registry name for aria2 line)
git clone --depth 1 https://github.com/AnInsomniacy/aria2-next.git .local/references/aria2-next

# DC++: no first-class GitHub canonical — SourceForge Mercurial (manual checkout).
#   https://sourceforge.net/p/dcplusplus/code/
#   https://dcplusplus.sourceforge.net/
# Optional git-friendly DC implementation from the same registry table:
git clone --depth 1 https://github.com/airdcpp/airdcpp-core.git .local/references/airdcpp-core
```

Refresh the registry document before relying on these URLs; they can move.
'@

Write-Host "Setting up local workspace under: $localRoot"
Ensure-Directory -Path $localRoot
Ensure-File -Path $trackerPath -Content $trackerTemplate
Ensure-Directory -Path $promptsDir
Ensure-Directory -Path $referencesDir
Ensure-File -Path $referencesReadme -Content $referencesReadmeContent
Ensure-Directory -Path $capturesDir
Ensure-Directory -Path $scratchpadDir

Write-Host ''
Write-Host 'Local workspace ready.'
Write-Host 'Remember: .local/ is gitignored; never commit its contents.'
exit 0
