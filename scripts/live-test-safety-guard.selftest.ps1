#!/usr/bin/env pwsh
# Self-test for scripts/live-test-safety-guard.ps1 using the mocked state
# path, so it runs on Linux CI without a Windows registry.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$guard = Join-Path $PSScriptRoot 'live-test-safety-guard.ps1'
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-guard-selftest-{0}" -f [guid]::NewGuid().Guid)
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$mock = Join-Path $tmp 'state.json'
$snap = Join-Path $tmp 'snap'
$failures = 0

$defaultExports = @(
	[pscustomobject]@{ Root = 'HKCU\Software\Envy'; View = 'Registry64'; File = 'restore-HKCU_Software_Envy-Registry64.reg' },
	[pscustomobject]@{ Root = 'HKLM\Software\Classes\CLSID'; View = 'Registry64'; File = 'restore-HKLM_Software_Classes_CLSID-Registry64.reg' },
	[pscustomobject]@{ Root = 'HKCU\Software\Classes\CLSID'; View = 'Registry64'; File = 'restore-HKCU_Software_Classes_CLSID-Registry64.reg' },
	[pscustomobject]@{ Root = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; View = 'Registry64'; File = 'restore-HKCU_Software_Microsoft_Windows_CurrentVersion_Run-Registry64.reg' }
)

function Write-State {
	param([string]$Isolation, [object[]]$Registry, [object[]]$Files, [object[]]$Exports = $defaultExports, [switch]$ExportFail, [object[]]$Processes = @())
	[pscustomobject]@{ isolation = $Isolation; registry = $Registry; files = $Files; exports = $Exports; exportFail = [bool]$ExportFail; processes = $Processes } |
		ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $mock -Encoding UTF8
}

function Invoke-Guard {
	param([string[]]$GuardArgs)
	$out = & pwsh -NoProfile -File $guard @GuardArgs -MockStatePath $mock 2>&1
	return [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out | Out-String) }
}

function Assert-Code {
	param([string]$Case, [int]$Expected, [object]$Result)
	if ($Result.Code -ne $Expected) {
		Write-Host "FAIL $Case`: expected exit $Expected, got $($Result.Code)`n$($Result.Out)"
		$script:failures++
	} else {
		Write-Host "ok   $Case (exit $Expected)"
	}
}

$baseReg = @(
	[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\ImageService'; Name = '.sti'; Kind = 'String'; Data = '{C9314782-CB91-40B8-B375-F631FF30C1C8}'; View = 'Registry64' },
	[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\LibraryBuilder'; Name = '.sti'; Kind = 'String'; Data = '{C937FE9E-FC47-49F8-A115-1925D95E1FE5}'; View = 'Registry64' },
	[pscustomobject]@{ Key = 'HKEY_LOCAL_MACHINE\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Program Files\Envy\Plugins\DocumentReader.dll'; View = 'Registry64' },
	[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Temp\build-a\DocumentReader.dll'; View = 'Registry64' }
)
$baseFiles = @(
	[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy'; Size = 0; Sha256 = '<dir>' },
	[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy\Envy.dat'; Size = 10; Sha256 = 'AAAA' }
)

try {
	# 1. Isolation unproven refuses the snapshot (fail closed).
	Write-State -Isolation '' -Registry $baseReg -Files $baseFiles
	Assert-Code 'unproven isolation blocks snapshot' 3 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snap))
	Assert-Code 'unproven isolation blocks check' 3 (Invoke-Guard @('-Action', 'CheckIsolation'))

	# 2. Proven isolation allows snapshot; unchanged state passes compare.
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles
	Assert-Code 'snapshot with proven isolation' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snap))
	$statusPath = Join-Path $snap 'guard-result.json'
	$capture = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
	if ($capture.status -ne 'NOT_RUN' -or $capture.action -ne 'Snapshot' -or $capture.exit_code -ne 0) {
		Write-Host 'FAIL a completed snapshot alone must leave comparison NOT_RUN'
		$failures++
	}
	Assert-Code 'unchanged state passes' 0 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))
	$comparison = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
	if ($comparison.status -ne 'PASS' -or $comparison.action -ne 'Compare' -or $comparison.exit_code -ne 0) {
		Write-Host 'FAIL an unchanged comparison must produce the final PASS verdict'
		$failures++
	}

	# 3. Isolated-profile subtree changes are advisory only.
	$withIsolated = $baseReg + @([pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Isolated\62A2ABE3'; Name = 'UserPath'; Kind = 'String'; Data = 'C:\Temp\profile'; View = 'Registry64' })
	Write-State -Isolation 'windows-sandbox' -Registry $withIsolated -Files $baseFiles
	$r = Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap)
	Assert-Code 'isolated subtree change is advisory' 0 $r
	if ($r.Out -notmatch 'INFO \(isolated profile\)') { Write-Host "FAIL advisory change not reported`n$($r.Out)"; $failures++ }

	# 4. The incident pattern: live plugin mapping and COM path rewritten.
	$incident = @(
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\ImageService'; Name = '.sti'; Kind = 'String'; Data = '{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}'; View = 'Registry64' },
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\LibraryBuilder'; Name = '.sti'; Kind = 'String'; Data = '{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}'; View = 'Registry64' },
		[pscustomobject]@{ Key = 'HKEY_LOCAL_MACHINE\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Users\u\AppData\Local\Temp\portable\Plugins\DocumentReader.dll'; View = 'Registry64' },
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Temp\build-a\DocumentReader.dll'; View = 'Registry64' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $incident -Files $baseFiles
	$r = Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap)
	Assert-Code 'live plugin mapping rewrite fails' 1 $r
	if ($r.Out -notmatch 'Plugins\\ImageService \[\.sti\]') { Write-Host "FAIL drift detail missing`n$($r.Out)"; $failures++ }
	if ($r.Out -notmatch 'restore-HKCU_Software_Envy-Registry64\.reg') { Write-Host "FAIL restore command does not name the recorded Envy export`n$($r.Out)"; $failures++ }
	if ($r.Out -notmatch 'restore-HKLM_Software_Classes_CLSID-Registry64\.reg') { Write-Host "FAIL restore command does not name the recorded CLSID export`n$($r.Out)"; $failures++ }
	if ($r.Out -match 'reg delete') { Write-Host "FAIL restore instructions offer deletion`n$($r.Out)"; $failures++ }
	if ($r.Out -match 'CLSID_\{C4CBDA0D') { Write-Host "FAIL restore command names a GUID export that was never written`n$($r.Out)"; $failures++ }

	# 5. Per-user COM server path change is drift even when plugin mappings stay put.
	$repoint = @(
		$baseReg[0], $baseReg[1], $baseReg[2],
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Temp\build-b\DocumentReader.dll'; View = 'Registry64' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $repoint -Files $baseFiles
	$r = Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap)
	Assert-Code 'per-user COM server path change fails' 1 $r
	if ($r.Out -notmatch 'restore-HKCU_Software_Classes_CLSID-Registry64\.reg') { Write-Host "FAIL per-user CLSID restore does not name the recorded export`n$($r.Out)"; $failures++ }

	# 6. Case-only registry data change is drift.
	$cased = @(
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\ImageService'; Name = '.sti'; Kind = 'String'; Data = '{c9314782-cb91-40b8-b375-f631ff30c1c8}'; View = 'Registry64' },
		$baseReg[1], $baseReg[2], $baseReg[3]
	)
	Write-State -Isolation 'windows-sandbox' -Registry $cased -Files $baseFiles
	Assert-Code 'case-only registry data change fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))

	# 7. Filesystem drift in a personal data directory fails.
	$changedFiles = @(
		[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy'; Size = 0; Sha256 = '<dir>' },
		[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy\Envy.dat'; Size = 11; Sha256 = 'BBBB' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $changedFiles
	Assert-Code 'data directory change fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))

	# 8. An unreadable watched file fails closed instead of hashing as unchanged.
	$unreadable = @(
		[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy'; Size = 0; Sha256 = '<dir>' },
		[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy\Envy.dat'; Size = 10; Sha256 = '<unreadable>' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $unreadable
	Assert-Code 'unreadable watched file fails snapshot' 1 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', (Join-Path $tmp 'snap-unreadable')))

	# 9. A failed restore export rejects the snapshot and leaves no snapshot.json.
	$snapFail = Join-Path $tmp 'snap-export-fail'
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles -ExportFail
	Assert-Code 'failed restore export rejects snapshot' 1 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snapFail))
	if (Test-Path -LiteralPath (Join-Path $snapFail 'snapshot.json')) { Write-Host 'FAIL incomplete snapshot.json was left in place'; $failures++ }

	# 10. Removed registry value fails.
	Write-State -Isolation 'windows-sandbox' -Registry @($baseReg[0], $baseReg[2], $baseReg[3]) -Files $baseFiles
	Assert-Code 'removed value fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))

	# 11. Compare without a snapshot fails closed.
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles
	Assert-Code 'compare without snapshot fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', (Join-Path $tmp 'missing')))

	# 12. Deliberate host run is allowed only with -AllowHostRun, and still guarded.
	Write-State -Isolation '' -Registry $baseReg -Files $baseFiles
	$snap2 = Join-Path $tmp 'snap2'
	Assert-Code 'host run with AllowHostRun snapshots' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snap2, '-AllowHostRun'))
	Assert-Code 'host run unchanged passes' 0 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap2))

	# 13. MULTI_SZ canonical form keeps element boundaries.
	$probe = & pwsh -NoProfile -File $guard -ProbeCanonical 2>&1
	if ($LASTEXITCODE -ne 0) {
		Write-Host "FAIL multi-string canonical forms collided`n$($probe | Out-String)"
		$failures++
	} else {
		Write-Host 'ok   multi-string canonical forms stay distinct (exit 0)'
	}

	# 14. A changed Run value restores from the recorded Run export, not Software\Microsoft.
	$runBase = $baseReg + @([pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Envy'; Kind = 'String'; Data = 'C:\Program Files\Envy\Envy.exe'; View = 'Registry64' })
	Write-State -Isolation 'windows-sandbox' -Registry $runBase -Files $baseFiles
	$snapRun = Join-Path $tmp 'snap-run'
	Assert-Code 'snapshot before Run change' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snapRun))
	$runChanged = $baseReg + @([pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Envy'; Kind = 'String'; Data = 'C:\Temp\portable\Envy.exe'; View = 'Registry64' })
	Write-State -Isolation 'windows-sandbox' -Registry $runChanged -Files $baseFiles
	$r = Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snapRun)
	Assert-Code 'Run value change fails' 1 $r
	if ($r.Out -notmatch 'restore-HKCU_Software_Microsoft_Windows_CurrentVersion_Run-Registry64\.reg') { Write-Host "FAIL Run restore does not name the recorded Run export`n$($r.Out)"; $failures++ }
	if ($r.Out -match 'HKCU\\Software\\Microsoft"') { Write-Host "FAIL Run restore targets Software\Microsoft`n$($r.Out)"; $failures++ }

	# 15. An Envy process that appears after the snapshot fails compare.
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles
	$snapProc = Join-Path $tmp 'snap-proc'
	Assert-Code 'snapshot before process appearance' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snapProc))
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles -Processes @([pscustomobject]@{ Id = 4242; Path = 'C:\Temp\portable\Envy.exe' })
	Assert-Code 'appeared Envy process fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snapProc))
	$resultFile = Join-Path $snapProc 'guard-result.json'
	if (-not (Test-Path -LiteralPath $resultFile)) { Write-Host 'FAIL process appearance did not write guard-result.json'; $failures++ }
	elseif ((Get-Content -LiteralPath $resultFile -Raw | ConvertFrom-Json).status -ne 'FAIL') { Write-Host 'FAIL process appearance status is not FAIL'; $failures++ }
	else { Write-Host 'ok   process appearance records FAIL' }

	$missing = Join-Path $tmp 'missing-status'
	Assert-Code 'compare without snapshot stays failed' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $missing))
	$missingResult = Join-Path $missing 'guard-result.json'
	if (-not (Test-Path -LiteralPath $missingResult)) { Write-Host 'FAIL missing snapshot did not write guard-result.json'; $failures++ }
	elseif ((Get-Content -LiteralPath $missingResult -Raw | ConvertFrom-Json).status -ne 'NOT_RUN') { Write-Host 'FAIL missing snapshot status is not NOT_RUN'; $failures++ }
	else { Write-Host 'ok   missing snapshot records NOT_RUN' }

	$legacySnap = Join-Path $tmp 'snap-legacy'
	Assert-Code 'snapshot before legacy fixture conversion' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $legacySnap))
	$legacyFile = Join-Path $legacySnap 'snapshot.json'
	$legacyState = Get-Content -LiteralPath $legacyFile -Raw | ConvertFrom-Json
	$legacyState.PSObject.Properties.Remove('Processes')
	$legacyState | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $legacyFile -Encoding UTF8
	Assert-Code 'comparison needs a fresh snapshot with process evidence' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $legacySnap))
	$legacyResult = Get-Content -LiteralPath (Join-Path $legacySnap 'guard-result.json') -Raw | ConvertFrom-Json
	if ($legacyResult.status -ne 'NOT_RUN') { Write-Host 'FAIL incomplete legacy comparison must record NOT_RUN'; $failures++ }

	# 16. Bundled plugin COM servers must match by filename even outside an Envy path.
	$swfBefore = @(
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Temp\other\SWFPlugin.dll'; View = 'Registry64' },
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32'; Name = '<key>'; Kind = 'Key'; Data = ''; View = 'Registry64' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $swfBefore -Files $baseFiles
	$snapSwf = Join-Path $tmp 'snap-swf'
	Assert-Code 'snapshot before SWFPlugin path change' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snapSwf))
	$swfAfter = @(
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Temp\other\SWFPlugin-new.dll'; View = 'Registry64' },
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32'; Name = '<key>'; Kind = 'Key'; Data = ''; View = 'Registry64' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $swfAfter -Files $baseFiles
	Assert-Code 'SWFPlugin path rewrite fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snapSwf))

	# 17. A blocked snapshot must discard a previous baseline in the same directory.
	$snapStale = Join-Path $tmp 'snap-stale'
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles
	Assert-Code 'baseline snapshot before blocked retry' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snapStale))
	if (-not (Test-Path -LiteralPath (Join-Path $snapStale 'snapshot.json'))) { Write-Host 'FAIL baseline snapshot missing'; $failures++ }
	Write-State -Isolation '' -Registry $baseReg -Files $baseFiles
	Assert-Code 'blocked snapshot refuses unproven isolation' 3 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snapStale))
	if (Test-Path -LiteralPath (Join-Path $snapStale 'snapshot.json')) { Write-Host 'FAIL blocked snapshot left a stale baseline'; $failures++ }
	else { Write-Host 'ok   blocked snapshot discarded the prior baseline' }
	Assert-Code 'compare after blocked snapshot stays NOT_RUN' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snapStale))

} finally {
	Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -gt 0) {
	Write-Host "live-test-safety-guard self-test: $failures failure(s)"
	exit 1
}
Write-Host 'live-test-safety-guard self-test: all cases passed'
exit 0
