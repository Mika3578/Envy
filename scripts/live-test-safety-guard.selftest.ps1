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

function Write-State {
	param([string]$Isolation, [object[]]$Registry, [object[]]$Files)
	[pscustomobject]@{ isolation = $Isolation; registry = $Registry; files = $Files } |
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
	[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\ImageService'; Name = '.sti'; Kind = 'String'; Data = '{C9314782-CB91-40B8-B375-F631FF30C1C8}' },
	[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\LibraryBuilder'; Name = '.sti'; Kind = 'String'; Data = '{C937FE9E-FC47-49F8-A115-1925D95E1FE5}' },
	[pscustomobject]@{ Key = 'HKEY_LOCAL_MACHINE\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Program Files\Envy\Plugins\DocumentReader.dll' }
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
	Assert-Code 'unchanged state passes' 0 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))

	# 3. Isolated-profile subtree changes are advisory only.
	$withIsolated = $baseReg + @([pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Isolated\62A2ABE3'; Name = 'UserPath'; Kind = 'String'; Data = 'C:\Temp\profile' })
	Write-State -Isolation 'windows-sandbox' -Registry $withIsolated -Files $baseFiles
	$r = Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap)
	Assert-Code 'isolated subtree change is advisory' 0 $r
	if ($r.Out -notmatch 'INFO \(isolated profile\)') { Write-Host "FAIL advisory change not reported`n$($r.Out)"; $failures++ }

	# 4. The incident pattern: live plugin mapping and COM path rewritten.
	$incident = @(
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\ImageService'; Name = '.sti'; Kind = 'String'; Data = '{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}' },
		[pscustomobject]@{ Key = 'HKEY_CURRENT_USER\Software\Envy\Envy\Plugins\LibraryBuilder'; Name = '.sti'; Kind = 'String'; Data = '{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}' },
		[pscustomobject]@{ Key = 'HKEY_LOCAL_MACHINE\Software\Classes\CLSID\{C4CBDA0D-CAD2-44E5-92CD-9F6E76BC56BC}\InprocServer32'; Name = ''; Kind = 'String'; Data = 'C:\Users\u\AppData\Local\Temp\portable\Plugins\DocumentReader.dll' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $incident -Files $baseFiles
	$r = Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap)
	Assert-Code 'live plugin mapping rewrite fails' 1 $r
	if ($r.Out -notmatch 'Plugins\\ImageService \[\.sti\]' -or $r.Out -notmatch 'reg import') { Write-Host "FAIL drift detail or restore info missing`n$($r.Out)"; $failures++ }

	# 5. Filesystem drift in a personal data directory fails.
	$changedFiles = @(
		[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy'; Size = 0; Sha256 = '<dir>' },
		[pscustomobject]@{ Path = 'C:\Users\u\AppData\Roaming\Envy\Envy.dat'; Size = 11; Sha256 = 'BBBB' }
	)
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $changedFiles
	Assert-Code 'data directory change fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))

	# 6. Removed registry value fails; added value fails.
	Write-State -Isolation 'windows-sandbox' -Registry @($baseReg[0], $baseReg[2]) -Files $baseFiles
	Assert-Code 'removed value fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap))

	# 7. Compare without a snapshot fails closed.
	Write-State -Isolation 'windows-sandbox' -Registry $baseReg -Files $baseFiles
	Assert-Code 'compare without snapshot fails' 1 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', (Join-Path $tmp 'missing')))

	# 8. Deliberate host run is allowed only with -AllowHostRun, and still guarded.
	Write-State -Isolation '' -Registry $baseReg -Files $baseFiles
	$snap2 = Join-Path $tmp 'snap2'
	Assert-Code 'host run with AllowHostRun snapshots' 0 (Invoke-Guard @('-Action', 'Snapshot', '-SnapshotDir', $snap2, '-AllowHostRun'))
	Assert-Code 'host run unchanged passes' 0 (Invoke-Guard @('-Action', 'Compare', '-SnapshotDir', $snap2))
} finally {
	Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -gt 0) {
	Write-Host "live-test-safety-guard self-test: $failures failure(s)"
	exit 1
}
Write-Host 'live-test-safety-guard self-test: all cases passed'
exit 0
