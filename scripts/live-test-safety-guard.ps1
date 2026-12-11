#!/usr/bin/env pwsh
# Live-test safety guard: registry and filesystem snapshot/diff around any
# Envy GUI or runtime launch performed outside CI.
#
# Background: a GUI launch with an "isolated" profile still rewrote live
# per-user state (HKCU\Software\Envy\Envy\Plugins\... and COM registration
# under HKCR / HKCU\Software\Classes). Data folders alone are not proof of
# isolation. This guard records the relevant state before a launch and
# compares it afterwards; any drift fails loudly and prints restore commands.
#
# Usage (Windows PowerShell 5.1 or PowerShell 7):
#   .\scripts\live-test-safety-guard.ps1 -Action CheckIsolation
#   .\scripts\live-test-safety-guard.ps1 -Action Snapshot -SnapshotDir C:\Temp\envy-guard
#   <run the live test inside Windows Sandbox or a VM checkpoint>
#   .\scripts\live-test-safety-guard.ps1 -Action Compare  -SnapshotDir C:\Temp\envy-guard
#
# Exit codes: 0 = PASS, 1 = drift or error (FAIL, fail closed), 3 = isolation
# unproven (BLOCKED; launch refused unless -AllowHostRun is given).
#
# The script never restores automatically. It writes restore-<key>.reg files
# and prints the exact commands for a human to run after review.
#
# -MockStatePath points at a JSON file that replaces the live registry and
# directory reads. It exists so the self-test can run on Linux CI.

[CmdletBinding()]
param(
	[ValidateSet('Snapshot', 'Compare', 'CheckIsolation')]
	[string]$Action = 'CheckIsolation',
	[string]$SnapshotDir,
	[string[]]$ExtraPath = @(),
	[switch]$AllowHostRun,
	[string]$MockStatePath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:ExitPass = 0
$script:ExitFail = 1
$script:ExitBlocked = 3

# Keys whose change is expected during an isolated-profile run and is reported
# as information only. Everything else under Software\Envy is guarded,
# including the live settings key Software\Envy\Envy.
$script:AdvisoryKeyPrefixes = @(
	'HKEY_CURRENT_USER\Software\Envy\Isolated'
)

# Plugin COM servers registered by Envy and its bundled plugins. Their
# InprocServer32 path is what a portable or throwaway build overwrites.
$script:PluginDllPattern = '(?i)(DocumentReader|ImageViewer|MediaPlayer|MediaLibraryBuilder|MediaImageServices|GFLImageServices|GFLLibraryBuilder|7ZipBuilder|RARBuilder|ZIPBuilder|Preview|SkinScan|RatDVDReader|WebHook)\.(dll|exe)'

function Test-IsWindowsHost {
	if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
	return [bool]$IsWindows
}

function Get-IsolationEvidence {
	# Returns the isolation kind proven by the environment, or $null.
	if ($MockStatePath) {
		$mock = Read-MockState
		if ($mock.ContainsKey('isolation')) { return [string]$mock['isolation'] }
		return $null
	}
	if (-not (Test-IsWindowsHost)) { return $null }

	# Windows Sandbox logs on as the built-in WDAGUtilityAccount.
	if ($env:USERNAME -eq 'WDAGUtilityAccount') { return 'windows-sandbox' }
	try {
		$model = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Model
		if ($model -match 'Virtual Machine|VMware|VirtualBox|KVM|QEMU|Xen|HVM|Parallels|Bochs') {
			return "virtual-machine:$model"
		}
	} catch {
		# Fail closed: an unreadable model is not evidence of a VM.
	}
	return $null
}

function Read-MockState {
	if (-not (Test-Path -LiteralPath $MockStatePath)) {
		throw "Mock state file not found: $MockStatePath"
	}
	$raw = Get-Content -LiteralPath $MockStatePath -Raw
	$obj = $raw | ConvertFrom-Json
	$table = @{}
	foreach ($p in $obj.PSObject.Properties) { $table[$p.Name] = $p.Value }
	return $table
}

function Get-WatchedRegistryTargets {
	# Roots scanned recursively plus the COM views that plugin registration
	# touches. HKCR is a merged view of HKLM\Software\Classes and
	# HKCU\Software\Classes, so both halves are captured explicitly.
	return @(
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Envy';                          Mode = 'tree';    Filter = '' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Classes';                       Mode = 'tree';    Filter = 'envy' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Classes\VirtualStore';          Mode = 'tree';    Filter = 'envy' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; Mode = 'values'; Filter = 'envy' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Envy';                          Mode = 'tree';    Filter = '' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\WOW6432Node\Envy';              Mode = 'tree';    Filter = '' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Classes';                       Mode = 'tree';    Filter = 'envy' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Classes\CLSID';                 Mode = 'tree';    Filter = 'plugin' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\WOW6432Node\Classes\CLSID';     Mode = 'tree';    Filter = 'plugin' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; Mode = 'values'; Filter = 'envy' }
	)
}

function Get-WatchedDirectories {
	$dirs = @()
	if ($env:APPDATA)      { $dirs += (Join-Path $env:APPDATA 'Envy') }
	if ($env:LOCALAPPDATA) { $dirs += (Join-Path $env:LOCALAPPDATA 'Envy') }
	$docs = $null
	try { $docs = [Environment]::GetFolderPath('MyDocuments') } catch { $docs = $null }
	if ($docs) { $dirs += (Join-Path $docs 'Envy Downloads') }
	if ($env:USERPROFILE) {
		$dirs += (Join-Path $env:USERPROFILE 'Downloads\Envy')
		$dirs += (Join-Path $env:USERPROFILE 'Downloads\Envy Downloads')
	}
	$dirs += $ExtraPath
	return @($dirs | Where-Object { $_ } | Select-Object -Unique)
}

function ConvertTo-CanonicalValue {
	param($Value, [string]$Kind)
	if ($null -eq $Value) { return '' }
	if ($Kind -eq 'Binary' -or $Kind -eq 'None') {
		return ([BitConverter]::ToString([byte[]]$Value) -replace '-', '')
	}
	if ($Value -is [array]) { return (@($Value | ForEach-Object { [string]$_ }) -join "`n") }
	return [string]$Value
}

function Test-EntryMatchesFilter {
	param([string]$Filter, [string]$KeyPath, [string]$Name, [string]$Data)
	if (-not $Filter) { return $true }
	$text = "$KeyPath|$Name|$Data"
	if ($Filter -eq 'envy') { return ($text -match '(?i)envy|shareaza') }
	if ($Filter -eq 'plugin') { return ($text -match $script:PluginDllPattern -or $text -match '(?i)envy|shareaza') }
	return $true
}

function Get-RegistryEntriesLive {
	$entries = New-Object System.Collections.Generic.List[object]
	foreach ($t in Get-WatchedRegistryTargets) {
		$hive = if ($t.Root -eq 'HKEY_CURRENT_USER') { [Microsoft.Win32.Registry]::CurrentUser } else { [Microsoft.Win32.Registry]::LocalMachine }
		$key = $null
		try { $key = $hive.OpenSubKey($t.Sub, $false) } catch { $key = $null }
		if ($null -eq $key) { continue }
		$key.Dispose()

		$stack = New-Object System.Collections.Generic.Stack[string]
		$stack.Push($t.Sub)
		while ($stack.Count -gt 0) {
			$sub = $stack.Pop()
			$k = $null
			try { $k = $hive.OpenSubKey($sub, $false) } catch { $k = $null }
			if ($null -eq $k) { continue }
			try {
				$full = "$($t.Root)\$sub"
				# The default value is part of COM registration (InprocServer32 path).
				$names = @($k.GetValueNames())
				if ($names -notcontains '') { $names = @('') + $names }
				foreach ($n in $names) {
					$kind = 'String'
					$val = $null
					try {
						$val = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
						if ($null -ne $val) { $kind = [string]$k.GetValueKind($n) }
					} catch { continue }
					if ($null -eq $val -and $n -eq '') { continue }
					$data = ConvertTo-CanonicalValue -Value $val -Kind $kind
					if (-not (Test-EntryMatchesFilter -Filter $t.Filter -KeyPath $full -Name $n -Data $data)) { continue }
					$entries.Add([pscustomobject]@{ Key = $full; Name = $n; Kind = $kind; Data = $data })
				}
				if ($t.Mode -eq 'tree') {
					foreach ($child in $k.GetSubKeyNames()) { $stack.Push("$sub\$child") }
				}
				# Record key existence so an empty key creation is still seen.
				$entries.Add([pscustomobject]@{ Key = $full; Name = '<key>'; Kind = 'Key'; Data = '' })
			} finally { $k.Dispose() }
		}
	}
	# Apply the filter to '<key>' markers: keep a key marker when the key or
	# any of its kept values matched, which is implied by a kept value or an
	# Envy match on the key path itself. For filtered roots, keep markers
	# only for keys that have at least one kept value or match by name.
	if ($entries.Count -eq 0) { return @() }
	$keptKeys = @{}
	foreach ($e in $entries) { if ($e.Name -ne '<key>') { $keptKeys[$e.Key] = $true } }
	return @($entries | Where-Object {
		if ($_.Name -ne '<key>') { return $true }
		if ($keptKeys.ContainsKey($_.Key)) { return $true }
		if ($_.Key -match '(?i)^HKEY_(CURRENT_USER|LOCAL_MACHINE)\\Software\\(WOW6432Node\\)?Envy') { return $true }
		return ($_.Key -match '(?i)envy|shareaza')
	})
}

function Get-RegistryEntriesMock {
	$mock = Read-MockState
	if (-not $mock.ContainsKey('registry') -or $null -eq $mock['registry']) { return @() }
	return @($mock['registry'] | ForEach-Object {
		[pscustomobject]@{ Key = [string]$_.Key; Name = [string]$_.Name; Kind = [string]$_.Kind; Data = [string]$_.Data }
	})
}

function Get-FileEntriesLive {
	$entries = New-Object System.Collections.Generic.List[object]
	foreach ($dir in Get-WatchedDirectories) {
		$full = [System.IO.Path]::GetFullPath($dir)
		if (-not (Test-Path -LiteralPath $full -PathType Container)) {
			$entries.Add([pscustomobject]@{ Path = $full; Size = -1; Sha256 = '<absent>' })
			continue
		}
		$entries.Add([pscustomobject]@{ Path = $full; Size = 0; Sha256 = '<dir>' })
		Get-ChildItem -LiteralPath $full -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
			$hash = ''
			try { $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } catch { $hash = '<unreadable>' }
			$entries.Add([pscustomobject]@{ Path = $_.FullName; Size = [int64]$_.Length; Sha256 = $hash })
		}
	}
	return @($entries)
}

function Get-FileEntriesMock {
	$mock = Read-MockState
	if (-not $mock.ContainsKey('files') -or $null -eq $mock['files']) { return @() }
	return @($mock['files'] | ForEach-Object {
		[pscustomobject]@{ Path = [string]$_.Path; Size = [int64]$_.Size; Sha256 = [string]$_.Sha256 }
	})
}

function Get-CurrentState {
	$reg = if ($MockStatePath) { Get-RegistryEntriesMock } else { Get-RegistryEntriesLive }
	$files = if ($MockStatePath) { Get-FileEntriesMock } else { Get-FileEntriesLive }
	return [pscustomobject]@{
		CapturedUtc = (Get-Date).ToUniversalTime().ToString('o')
		Machine     = [string]$env:COMPUTERNAME
		User        = [string]$env:USERNAME
		Isolation   = [string](Get-IsolationEvidence)
		AllowHostRun = [bool]$AllowHostRun
		Registry    = @($reg | Sort-Object Key, Name)
		Files       = @($files | Sort-Object Path)
	}
}

function Test-AdvisoryKey {
	param([string]$Key)
	foreach ($p in $script:AdvisoryKeyPrefixes) {
		if ($Key -eq $p -or $Key.StartsWith("$p\", [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
	}
	return $false
}

function ConvertTo-RegFileName {
	param([string]$Root)
	return 'restore-' + (($Root -replace '[\\/:*?"<>| ]', '_')) + '.reg'
}

function Export-RestoreFiles {
	param([string]$Dir)
	if ($MockStatePath) { return @() }
	$written = @()
	foreach ($t in Get-WatchedRegistryTargets) {
		$short = if ($t.Root -eq 'HKEY_CURRENT_USER') { 'HKCU' } else { 'HKLM' }
		$probe = & reg.exe query "$short\$($t.Sub)" 2>$null
		if ($LASTEXITCODE -ne 0) { continue }
		$file = Join-Path $Dir (ConvertTo-RegFileName -Root "$short\$($t.Sub)")
		& reg.exe export "$short\$($t.Sub)" $file /y *> $null
		if ($LASTEXITCODE -eq 0) { $written += $file }
	}
	return $written
}

function Assert-IsolationOrAllowed {
	$evidence = Get-IsolationEvidence
	if ($evidence) {
		Write-Host "Isolation proven: $evidence"
		return $true
	}
	if ($AllowHostRun) {
		Write-Warning 'Isolation NOT proven. Continuing only because -AllowHostRun was given; the snapshot/compare steps remain mandatory.'
		return $true
	}
	Write-Host 'BLOCKED: isolation is unproven. Run GUI live tests only inside Windows Sandbox or a VM, or pass -AllowHostRun deliberately for a maintainer-supervised host run guarded by snapshot/compare.'
	return $false
}

function Invoke-Snapshot {
	if (-not $SnapshotDir) { throw '-SnapshotDir is required for Snapshot' }
	if (-not $MockStatePath -and -not (Test-IsWindowsHost)) { throw 'Snapshot reads the live registry and requires Windows (or -MockStatePath for tests).' }
	if (-not (Assert-IsolationOrAllowed)) { exit $script:ExitBlocked }

	New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null
	$state = Get-CurrentState
	$state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $SnapshotDir 'snapshot.json') -Encoding UTF8
	$exports = Export-RestoreFiles -Dir $SnapshotDir
	Write-Host ("Snapshot written to {0}: {1} registry entries, {2} file entries, {3} restore exports." -f $SnapshotDir, $state.Registry.Count, $state.Files.Count, @($exports).Count)
	exit $script:ExitPass
}

function Invoke-Compare {
	if (-not $SnapshotDir) { throw '-SnapshotDir is required for Compare' }
	$snapFile = Join-Path $SnapshotDir 'snapshot.json'
	if (-not (Test-Path -LiteralPath $snapFile)) {
		Write-Host "FAIL: no snapshot at $snapFile. A live test without a pre-run snapshot cannot be trusted."
		exit $script:ExitFail
	}
	if (-not $MockStatePath -and -not (Test-IsWindowsHost)) { throw 'Compare reads the live registry and requires Windows (or -MockStatePath for tests).' }

	$before = Get-Content -LiteralPath $snapFile -Raw | ConvertFrom-Json
	$after = Get-CurrentState

	$diffs = New-Object System.Collections.Generic.List[object]
	$advisory = New-Object System.Collections.Generic.List[object]

	# Registry diff keyed by Key + Name.
	$sep = [string][char]0
	$bReg = @{}; foreach ($e in @($before.Registry)) { if ($null -ne $e) { $bReg["$($e.Key)$sep$($e.Name)"] = $e } }
	$aReg = @{}; foreach ($e in @($after.Registry))  { if ($null -ne $e) { $aReg["$($e.Key)$sep$($e.Name)"] = $e } }
	foreach ($id in @(@($bReg.Keys) + @($aReg.Keys) | Select-Object -Unique)) {
		$b = $bReg[$id]; $a = $aReg[$id]
		$change = $null
		if ($null -eq $b) { $change = [pscustomobject]@{ Kind = 'reg-added';   Item = "$($a.Key) [$($a.Name)]"; Before = ''; After = $a.Data; Key = $a.Key } }
		elseif ($null -eq $a) { $change = [pscustomobject]@{ Kind = 'reg-removed'; Item = "$($b.Key) [$($b.Name)]"; Before = $b.Data; After = ''; Key = $b.Key } }
		elseif ($b.Data -ne $a.Data -or $b.Kind -ne $a.Kind) { $change = [pscustomobject]@{ Kind = 'reg-changed'; Item = "$($a.Key) [$($a.Name)]"; Before = $b.Data; After = $a.Data; Key = $a.Key } }
		if ($null -eq $change) { continue }
		if (Test-AdvisoryKey -Key $change.Key) { $advisory.Add($change) } else { $diffs.Add($change) }
	}

	# Filesystem diff keyed by Path.
	$bFs = @{}; foreach ($e in @($before.Files)) { $bFs[[string]$e.Path] = $e }
	$aFs = @{}; foreach ($e in @($after.Files))  { $aFs[[string]$e.Path] = $e }
	foreach ($id in @(@($bFs.Keys) + @($aFs.Keys) | Select-Object -Unique)) {
		$b = $bFs[$id]; $a = $aFs[$id]
		if ($null -eq $b) { $diffs.Add([pscustomobject]@{ Kind = 'file-added';   Item = $a.Path; Before = ''; After = $a.Sha256; Key = '' }) }
		elseif ($null -eq $a) { $diffs.Add([pscustomobject]@{ Kind = 'file-removed'; Item = $b.Path; Before = $b.Sha256; After = ''; Key = '' }) }
		elseif ($b.Sha256 -ne $a.Sha256 -or [int64]$b.Size -ne [int64]$a.Size) { $diffs.Add([pscustomobject]@{ Kind = 'file-changed'; Item = $a.Path; Before = $b.Sha256; After = $a.Sha256; Key = '' }) }
	}

	$report = Join-Path $SnapshotDir 'compare-report.txt'
	$lines = New-Object System.Collections.Generic.List[string]
	$lines.Add("Compare at $((Get-Date).ToUniversalTime().ToString('o')) UTC; snapshot from $($before.CapturedUtc)")
	foreach ($d in $advisory) { $lines.Add("INFO (isolated profile) $($d.Kind): $($d.Item) '$($d.Before)' -> '$($d.After)'") }
	foreach ($d in $diffs)    { $lines.Add("DRIFT $($d.Kind): $($d.Item) '$($d.Before)' -> '$($d.After)'") }

	if ($diffs.Count -eq 0) {
		$lines.Add('PASS: guarded registry keys and data directories are unchanged.')
		$lines | Set-Content -LiteralPath $report -Encoding UTF8
		$lines | ForEach-Object { Write-Host $_ }
		exit $script:ExitPass
	}

	$lines.Add("FAIL: $($diffs.Count) guarded change(s) detected. Treat this run as an isolation failure.")
	$lines.Add('Restore information (review before applying; nothing was restored automatically):')
	$roots = @($diffs | Where-Object { $_.Key } | ForEach-Object {
		$parts = $_.Key -split '\\'
		$short = if ($parts[0] -eq 'HKEY_CURRENT_USER') { 'HKCU' } else { 'HKLM' }
		$depth = if ($parts[1] -eq 'Software' -and $parts.Count -gt 3 -and $parts[2] -eq 'Classes') { if ($parts[3] -eq 'CLSID') { 5 } else { 4 } } elseif ($parts.Count -gt 3 -and $parts[2] -eq 'WOW6432Node') { 4 } else { 3 }
		$depth = [Math]::Min($depth, $parts.Count)
		"$short\" + (($parts[1..($depth - 1)]) -join '\')
	} | Select-Object -Unique)
	foreach ($r in $roots) {
		$file = Join-Path $SnapshotDir (ConvertTo-RegFileName -Root $r)
		$shortRoot = $r
		$lines.Add("  reg delete `"$shortRoot`" /f    # only if the subtree must be reset exactly")
		$lines.Add("  reg import `"$file`"")
	}
	if (@($diffs | Where-Object { $_.Kind -like 'file-*' }).Count -gt 0) {
		$lines.Add('  Files: restore changed or removed files from backup; delete files listed as file-added only after confirming they belong to the test run.')
	}
	$lines.Add('  Inside a VM, restoring the pre-test checkpoint is preferred over registry surgery.')
	$lines | Set-Content -LiteralPath $report -Encoding UTF8
	$lines | ForEach-Object { Write-Host $_ }
	Write-Host "FAIL: live state changed during the test. Report: $report"
	exit $script:ExitFail
}

try {
	switch ($Action) {
		'CheckIsolation' {
			if (Assert-IsolationOrAllowed) { exit $script:ExitPass } else { exit $script:ExitBlocked }
		}
		'Snapshot' { Invoke-Snapshot }
		'Compare'  { Invoke-Compare }
	}
} catch {
	Write-Host "FAIL: guard error: $($_.Exception.Message)"
	exit $script:ExitFail
}
