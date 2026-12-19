#!/usr/bin/env pwsh
#Requires -Version 7.0
<#
.SYNOPSIS
  Fast local quality gate for Envy (pre-push / pre-commit style).

.DESCRIPTION
  Runs inexpensive checks only. Prefer this before every push.
  For the full local analogue of GitHub PR gates, use .\scripts\ci-verify.ps1

.NOTES
  Exit code 0 = pass. Non-zero = fail.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = git rev-parse --show-toplevel 2>$null
if (-not $root) { throw 'Not inside a git repository.' }
Set-Location $root

Write-Host '== Envy ci-fast ==' -ForegroundColor Cyan

# Differential format check when clang-format is available (optional locally).
$clangFormat = Get-Command clang-format -ErrorAction SilentlyContinue
if ($clangFormat) {
	Write-Host '-- clang-format --dry-run (changed C/C++ under Envy/)' -ForegroundColor DarkCyan
	$base = 'origin/develop'
	git rev-parse --verify $base 2>$null | Out-Null
	if ($LASTEXITCODE -ne 0) { $base = 'develop' }
	$files = @(git diff --name-only --diff-filter=ACMR "$base..." -- 'Envy/*.cpp' 'Envy/*.h' 'TorrentEnvy/*.cpp' 'TorrentEnvy/*.h' 'HashLib/*.cpp' 'HashLib/*.h' 2>$null)
	foreach ($f in $files) {
		if (-not (Test-Path -LiteralPath $f)) { continue }
		& clang-format --dry-run --Werror $f
		if ($LASTEXITCODE -ne 0) {
			Write-Error "clang-format failed: $f"
			exit 1
		}
	}
} else {
	Write-Host '-- clang-format not on PATH (skip local format; CI Format Check still runs)' -ForegroundColor DarkYellow
}

# Sanity: no obvious conflict markers in tracked changes
$dirty = @(git diff --name-only HEAD)
foreach ($f in $dirty) {
	if (-not (Test-Path -LiteralPath $f)) { continue }
	if (Select-String -Path $f -Pattern '^(<<<<<<<|=======|>>>>>>>)' -Quiet) {
		Write-Error "Conflict marker in $f"
		exit 1
	}
}

# Interop evidence vocabulary (cheap; no peers / no production protocol code).
# Probe real interpreters only: Windows Store app-execution aliases often make
# Get-Command succeed while the stub cannot run Python.
function Resolve-UsablePython {
	$names = @('python3', 'python', 'py')
	foreach ($name in $names) {
		$cmds = @(Get-Command $name -ErrorAction SilentlyContinue | ForEach-Object { $_ })
		foreach ($cmd in $cmds) {
			$candidate = $null
			if ($cmd.PSObject.Properties['Source'] -and $cmd.Source) {
				$candidate = [string]@($cmd.Source)[0]
			} elseif ($cmd.PSObject.Properties['Path'] -and $cmd.Path) {
				$candidate = [string]@($cmd.Path)[0]
			}
			if (-not $candidate) { continue }
			# Skip common Windows Store alias stubs.
			if ($candidate -match '(?i)[\\/]WindowsApps[\\/]') { continue }
			$probe = & $candidate -c "import sys; print(sys.version_info[0])" 2>$null
			if ($LASTEXITCODE -ne 0) { continue }
			$major = ([string]$probe).Trim()
			if ($major -match '^[23]$') {
				return $candidate
			}
		}
	}
	return $null
}

$pythonExe = Resolve-UsablePython
if ($pythonExe) {
	Write-Host '-- interop evidence vocabulary --' -ForegroundColor DarkCyan
	& $pythonExe (Join-Path $root 'tools/interop/check_evidence_vocabulary.py')
	if ($LASTEXITCODE -ne 0) {
		Write-Error 'Interop evidence vocabulary check failed.'
		exit 1
	}
} else {
	Write-Host '-- usable python not on PATH (skip evidence vocabulary; interop CI still runs) --' -ForegroundColor DarkYellow
}

Write-Host 'ci-fast OK' -ForegroundColor Green
exit 0
