#!/usr/bin/env pwsh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Live registry check for scripts/live-test-safety-guard.ps1.
# Runs only on a GitHub-hosted Windows runner and touches that runner's
# HKCU only. It refuses to start on any other machine so a personal
# profile is never the target.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
	Write-Host 'REFUSED: live registry check runs only on a GitHub-hosted Windows runner.'
	exit 1
}

$guard = Join-Path $PSScriptRoot 'live-test-safety-guard.ps1'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-guard-live-{0}" -f [guid]::NewGuid().Guid)
New-Item -ItemType Directory -Path $root -Force | Out-Null
$failures = 0
$probeName = 'GuardLiveProbe'
$createdEnvy = $false
$createdEnvyChild = $false
$createdIsolated = $false

function Invoke-Guard {
	param([string[]]$GuardArgs)
	$output = & pwsh -NoProfile -File $guard @GuardArgs 2>&1 | Out-String
	$code = $LASTEXITCODE
	return [pscustomobject]@{ Code = [int]$code; Output = [string]$output }
}

function Assert-Case {
	param([string]$Name, [int]$Expected, [int]$Actual, [string]$Output, [string]$MustContain = '')
	$ok = ($Actual -eq $Expected)
	if ($MustContain -and ($Output -notmatch [regex]::Escape($MustContain))) { $ok = $false }
	if ($ok) {
		Write-Host ("ok   {0} (exit {1})" -f $Name, $Actual)
	} else {
		Write-Host ("FAIL {0}: expected exit {1}, got {2}" -f $Name, $Expected, $Actual)
		foreach ($line in @($Output -split '\r?\n')) {
			if ($line -match 'FAIL|BLOCKED|Cannot |error|export') {
				Write-Host ("  guard: {0}" -f $line.Trim())
			}
		}
		$script:failures++
	}
}

function Get-ResultStatus {
	param([string]$Dir)
	$path = Join-Path $Dir 'guard-result.json'
	if (-not (Test-Path -LiteralPath $path)) { return '' }
	$json = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
	return [string]$json.status
}

function Test-KeyExists {
	param([string]$Sub)
	$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Sub, $false)
	if ($null -eq $key) { return $false }
	$key.Dispose()
	return $true
}

$model = ''
try {
	$model = [string](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Model
} catch {
	$model = ''
}
$vmPattern = 'Virtual Machine|VMware|VirtualBox|KVM|QEMU|Xen|HVM|Parallels|Bochs'
$isolationProven = ($env:USERNAME -eq 'WDAGUtilityAccount') -or ($model -match $vmPattern)
Write-Host ("runner user={0} model={1} isolationProven={2}" -f $env:USERNAME, $model, $isolationProven)

$hadEnvy = Test-KeyExists 'Software\Envy'
$hadEnvyChild = Test-KeyExists 'Software\Envy\Envy'
$hadIsolated = Test-KeyExists 'Software\Envy\Isolated'

try {
	$check = Invoke-Guard -GuardArgs @('-Action', 'CheckIsolation')
	if ($isolationProven) {
		Assert-Case -Name 'CheckIsolation accepts proven isolation' -Expected 0 -Actual $check.Code -Output $check.Output -MustContain 'Isolation proven'
	} else {
		Assert-Case -Name 'CheckIsolation refuses unproven isolation' -Expected 3 -Actual $check.Code -Output $check.Output -MustContain 'BLOCKED'
	}

	$blockedDir = Join-Path $root 'blocked'
	$plain = Invoke-Guard -GuardArgs @('-Action', 'Snapshot', '-SnapshotDir', $blockedDir)
	if ($isolationProven) {
		Assert-Case -Name 'Snapshot accepts proven isolation' -Expected 0 -Actual $plain.Code -Output $plain.Output
		$status = Get-ResultStatus -Dir $blockedDir
		if ($status -ne 'NOT_RUN') {
			Write-Host ("FAIL snapshot status expected NOT_RUN, got {0}" -f $status)
			$failures++
		} else {
			Write-Host 'ok   snapshot status stays NOT_RUN'
		}
		$snapDir = $blockedDir
	} else {
		Assert-Case -Name 'Snapshot refuses unproven isolation' -Expected 3 -Actual $plain.Code -Output $plain.Output -MustContain 'BLOCKED'
		$status = Get-ResultStatus -Dir $blockedDir
		if ($status -ne 'BLOCKED') {
			Write-Host ("FAIL refused snapshot status expected BLOCKED, got {0}" -f $status)
			$failures++
		} else {
			Write-Host 'ok   refused snapshot status is BLOCKED'
		}
		$snapDir = Join-Path $root 'allowed'
		$allowed = Invoke-Guard -GuardArgs @('-Action', 'Snapshot', '-SnapshotDir', $snapDir, '-AllowHostRun')
		Assert-Case -Name 'Snapshot accepts deliberate AllowHostRun' -Expected 0 -Actual $allowed.Code -Output $allowed.Output
		$status = Get-ResultStatus -Dir $snapDir
		if ($status -ne 'NOT_RUN') {
			Write-Host ("FAIL allowed snapshot status expected NOT_RUN, got {0}" -f $status)
			$failures++
		} else {
			Write-Host 'ok   allowed snapshot status stays NOT_RUN'
		}
	}

	$compareArgs = @('-Action', 'Compare', '-SnapshotDir', $snapDir)
	if (-not $isolationProven) { $compareArgs += '-AllowHostRun' }
	$same = Invoke-Guard -GuardArgs $compareArgs
	Assert-Case -Name 'Compare accepts unchanged runner state' -Expected 0 -Actual $same.Code -Output $same.Output -MustContain 'PASS'
	$status = Get-ResultStatus -Dir $snapDir
	if ($status -ne 'PASS') {
		Write-Host ("FAIL unchanged compare status expected PASS, got {0}" -f $status)
		$failures++
	} else {
		Write-Host 'ok   unchanged compare status is PASS'
	}

	$missing = Join-Path $root 'missing'
	New-Item -ItemType Directory -Path $missing -Force | Out-Null
	$noSnap = Invoke-Guard -GuardArgs @('-Action', 'Compare', '-SnapshotDir', $missing)
	Assert-Case -Name 'Compare refuses a missing snapshot' -Expected 1 -Actual $noSnap.Code -Output $noSnap.Output -MustContain 'FAIL'
	$status = Get-ResultStatus -Dir $missing
	if ($status -ne 'NOT_RUN') {
		Write-Host ("FAIL missing snapshot status expected NOT_RUN, got {0}" -f $status)
		$failures++
	} else {
		Write-Host 'ok   missing snapshot status is NOT_RUN'
	}

	$artifactDir = Join-Path $root 'artifacts\guard'
	$artifact = Invoke-Guard -GuardArgs @('-Action', 'Snapshot', '-SnapshotDir', $artifactDir, '-AllowHostRun')
	Assert-Case -Name 'Snapshot refuses a directory under artifacts' -Expected 1 -Actual $artifact.Code -Output $artifact.Output -MustContain 'FAIL'

	$driftDir = Join-Path $root 'drift'
	$driftSnapArgs = @('-Action', 'Snapshot', '-SnapshotDir', $driftDir)
	if (-not $isolationProven) { $driftSnapArgs += '-AllowHostRun' }
	$driftSnap = Invoke-Guard -GuardArgs $driftSnapArgs
	Assert-Case -Name 'Snapshot before guarded drift' -Expected 0 -Actual $driftSnap.Code -Output $driftSnap.Output

	if (-not $hadEnvy) { $createdEnvy = $true }
	if (-not $hadEnvyChild) { $createdEnvyChild = $true }
	$envyKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Envy\Envy')
	try {
		$envyKey.SetValue($probeName, 'drift-1', [Microsoft.Win32.RegistryValueKind]::String)
	} finally {
		$envyKey.Dispose()
	}

	$driftCompareArgs = @('-Action', 'Compare', '-SnapshotDir', $driftDir)
	if (-not $isolationProven) { $driftCompareArgs += '-AllowHostRun' }
	$drift = Invoke-Guard -GuardArgs $driftCompareArgs
	Assert-Case -Name 'Compare refuses guarded HKCU drift' -Expected 1 -Actual $drift.Code -Output $drift.Output -MustContain 'FAIL'
	$status = Get-ResultStatus -Dir $driftDir
	if ($status -ne 'FAIL') {
		Write-Host ("FAIL drift compare status expected FAIL, got {0}" -f $status)
		$failures++
	} else {
		Write-Host 'ok   drift compare status is FAIL'
	}
	if ($drift.Output -match 'reg delete') {
		Write-Host 'FAIL drift report printed reg delete'
		$failures++
	} else {
		Write-Host 'ok   drift report does not print reg delete'
	}

	$cleanup = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Envy\Envy', $true)
	if ($null -ne $cleanup) {
		try { $cleanup.DeleteValue($probeName, $false) } finally { $cleanup.Dispose() }
	}

	$advDir = Join-Path $root 'advisory'
	$advSnapArgs = @('-Action', 'Snapshot', '-SnapshotDir', $advDir)
	if (-not $isolationProven) { $advSnapArgs += '-AllowHostRun' }
	$advSnap = Invoke-Guard -GuardArgs $advSnapArgs
	Assert-Case -Name 'Snapshot before advisory change' -Expected 0 -Actual $advSnap.Code -Output $advSnap.Output

	if (-not $hadIsolated) { $createdIsolated = $true }
	if (-not $hadEnvy) { $createdEnvy = $true }
	$isoKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Envy\Isolated')
	try {
		$isoKey.SetValue($probeName, 'advisory-1', [Microsoft.Win32.RegistryValueKind]::String)
	} finally {
		$isoKey.Dispose()
	}
	$advCompareArgs = @('-Action', 'Compare', '-SnapshotDir', $advDir)
	if (-not $isolationProven) { $advCompareArgs += '-AllowHostRun' }
	$adv = Invoke-Guard -GuardArgs $advCompareArgs
	Assert-Case -Name 'Compare accepts isolated-profile advisory change' -Expected 0 -Actual $adv.Code -Output $adv.Output -MustContain 'PASS'

	$hostCheck = Invoke-Guard -GuardArgs @('-Action', 'CheckIsolation', '-AllowHostRun')
	Assert-Case -Name 'CheckIsolation accepts AllowHostRun' -Expected 0 -Actual $hostCheck.Code -Output $hostCheck.Output
} finally {
	$isoWrite = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Envy\Isolated', $true)
	if ($null -ne $isoWrite) {
		try { $isoWrite.DeleteValue($probeName, $false) } catch { } finally { $isoWrite.Dispose() }
	}
	$envyWrite = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Envy\Envy', $true)
	if ($null -ne $envyWrite) {
		try { $envyWrite.DeleteValue($probeName, $false) } catch { } finally { $envyWrite.Dispose() }
	}
	if ($createdIsolated) {
		try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\Envy\Isolated', $false) } catch { }
	}
	if ($createdEnvyChild) {
		try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\Envy\Envy', $false) } catch { }
	}
	if ($createdEnvy) {
		try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\Envy', $false) } catch { }
	}
	if (Test-Path -LiteralPath $root) {
		Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
	}
}

if ($failures -gt 0) {
	Write-Host ("live-test-safety-guard windows live check: {0} failure(s)" -f $failures)
	exit 1
}
Write-Host 'live-test-safety-guard windows live check: all cases passed'
exit 0
