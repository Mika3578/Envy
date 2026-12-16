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
# The script never restores automatically. It writes restore-*.reg files
# and prints import commands for the exports that the snapshot actually wrote.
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
	[string]$MockStatePath,
	[switch]$ProbeCanonical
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
# Filenames must match even when the COM server path sits outside an Envy
# directory. WebHook32/WebHook64 are separate binaries from a bare WebHook.
$script:PluginDllPattern = '(?i)(DocumentReader|ImageViewer|MediaPlayer|MediaLibraryBuilder|MediaImageServices|GFLImageServices|GFLLibraryBuilder|7ZipBuilder|RARBuilder|ZIPBuilder|Preview|SkinScan|RatDVDReader|WebHook(?:32|64)?|SWFPlugin|ShortURL|VirusTotal|SearchExport|WindowsThumbnail|TextViewer|FictionBookReader)\.(dll|exe)'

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
	# Per-user registration writes HKCU\Software\Classes\CLSID, so that tree
	# uses the same plugin filter as the machine CLSID trees.
	return @(
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Envy';                          Mode = 'tree';    Filter = '' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Classes';                       Mode = 'tree';    Filter = 'envy' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Classes\CLSID';                 Mode = 'tree';    Filter = 'plugin' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Classes\VirtualStore';          Mode = 'tree';    Filter = 'envy' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Classes\VirtualStore\Machine\Software\Classes\CLSID'; Mode = 'tree'; Filter = 'plugin' },
		@{ Root = 'HKEY_CURRENT_USER';  Sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; Mode = 'values'; Filter = 'envy' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Envy';                          Mode = 'tree';    Filter = '' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\WOW6432Node\Envy';              Mode = 'tree';    Filter = '' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Classes';                       Mode = 'tree';    Filter = 'envy' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Classes\CLSID';                 Mode = 'tree';    Filter = 'plugin' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\WOW6432Node\Classes\CLSID';     Mode = 'tree';    Filter = 'plugin' },
		@{ Root = 'HKEY_LOCAL_MACHINE'; Sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; Mode = 'values'; Filter = 'envy' }
	)
}

function Get-RegistryViews {
	# Open both views explicitly so a 32-bit host still sees the 64-bit CLSID
	# view, and a 64-bit host still sees the redirected 32-bit view.
	if (-not [Environment]::Is64BitOperatingSystem) {
		return @([Microsoft.Win32.RegistryView]::Registry32)
	}
	return @(
		[Microsoft.Win32.RegistryView]::Registry64,
		[Microsoft.Win32.RegistryView]::Registry32
	)
}

function Get-RegistryHiveKind {
	param([string]$Root)
	if ($Root -eq 'HKEY_CURRENT_USER') { return [Microsoft.Win32.RegistryHive]::CurrentUser }
	return [Microsoft.Win32.RegistryHive]::LocalMachine
}

function Get-DownloadsFolder {
	# Match Envy's GetDownloadsFolder: the Windows Downloads known folder,
	# which may be redirected away from %USERPROFILE%\Downloads.
	if ($MockStatePath) {
		$mock = Read-MockState
		if ($mock.ContainsKey('downloads') -and $mock['downloads']) { return [string]$mock['downloads'] }
	}
	if (Test-IsWindowsHost) {
		try {
			$shell = New-Object -ComObject Shell.Application
			$folder = $shell.NameSpace('shell:Downloads')
			if ($null -ne $folder -and $null -ne $folder.Self -and $folder.Self.Path) {
				return [string]$folder.Self.Path
			}
		} catch {
			# Fall back to the profile path below.
		}
	}
	if ($env:USERPROFILE) { return (Join-Path $env:USERPROFILE 'Downloads') }
	return $null
}

function Get-WatchedDirectories {
	$dirs = @()
	if ($env:APPDATA)      { $dirs += (Join-Path $env:APPDATA 'Envy') }
	if ($env:LOCALAPPDATA) { $dirs += (Join-Path $env:LOCALAPPDATA 'Envy') }
	$docs = $null
	try { $docs = [Environment]::GetFolderPath('MyDocuments') } catch { $docs = $null }
	if ($docs) { $dirs += (Join-Path $docs 'Envy Downloads') }
	$downloads = Get-DownloadsFolder
	if ($downloads) {
		$dirs += (Join-Path $downloads 'Envy')
		$dirs += (Join-Path $downloads 'Envy Downloads')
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
	if ($Kind -eq 'MultiString' -or $Value -is [array]) {
		# Encode each element as JSON so an embedded newline cannot collide
		# with a boundary between two elements.
		$items = @($Value | ForEach-Object { [string]$_ })
		$encoded = @($items | ForEach-Object { ConvertTo-Json -InputObject ([string]$_) -Compress })
		return 'multi:[' + ($encoded -join ',') + ']'
	}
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
	foreach ($view in Get-RegistryViews) {
		foreach ($t in Get-WatchedRegistryTargets) {
			$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey((Get-RegistryHiveKind -Root $t.Root), $view)
			try {
				$key = $null
				try { $key = $base.OpenSubKey($t.Sub, $false) } catch {
					throw "Cannot read registry key $($t.Root)\$($t.Sub) view ${view}: $($_.Exception.Message)"
				}
				if ($null -eq $key) { continue }
				$key.Dispose()

				$stack = New-Object System.Collections.Generic.Stack[string]
				$stack.Push($t.Sub)
				while ($stack.Count -gt 0) {
					$sub = $stack.Pop()
					$k = $null
					try { $k = $base.OpenSubKey($sub, $false) } catch {
						throw "Cannot read registry key $($t.Root)\$sub view ${view}: $($_.Exception.Message)"
					}
					if ($null -eq $k) { continue }
					try {
						$full = "$($t.Root)\$sub"
						$viewName = [string]$view
						# The default value is part of COM registration (InprocServer32 path).
						$names = @($k.GetValueNames())
						if ($names -notcontains '') { $names = @('') + $names }
						foreach ($n in $names) {
							if ($n -eq '' -and (@($k.GetValueNames()) -notcontains '')) { continue }
							$kind = 'String'
							$val = $null
							try {
								$val = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
								if ($null -ne $val) { $kind = [string]$k.GetValueKind($n) }
							} catch {
								throw "Cannot read registry value '$n' under $full view ${view}: $($_.Exception.Message)"
							}
							if ($null -eq $val -and $n -eq '') { continue }
							$data = ConvertTo-CanonicalValue -Value $val -Kind $kind
							if (-not (Test-EntryMatchesFilter -Filter $t.Filter -KeyPath $full -Name $n -Data $data)) { continue }
							$entries.Add([pscustomobject]@{ Key = $full; Name = $n; Kind = $kind; Data = $data; View = $viewName })
						}
						if ($t.Mode -eq 'tree') {
							try {
								foreach ($child in $k.GetSubKeyNames()) { $stack.Push("$sub\$child") }
							} catch {
								throw "Cannot enumerate registry key $full view ${view}: $($_.Exception.Message)"
							}
						}
						# Record key existence so an empty key creation is still seen.
						$entries.Add([pscustomobject]@{ Key = $full; Name = '<key>'; Kind = 'Key'; Data = ''; View = $viewName })
					} finally { $k.Dispose() }
				}
			} finally { $base.Dispose() }
		}
	}
	# Apply the filter to '<key>' markers: keep a key marker when the key or
	# any of its kept values matched, which is implied by a kept value or an
	# Envy match on the key path itself. For filtered roots, keep markers
	# only for keys that have at least one kept value or match by name.
	if ($entries.Count -eq 0) { return @() }
	$keptKeys = @{}
	foreach ($e in $entries) {
		if ($e.Name -ne '<key>') { $keptKeys["$($e.View)|$($e.Key)"] = $true }
	}
	return @($entries | Where-Object {
		if ($_.Name -ne '<key>') { return $true }
		if ($keptKeys.ContainsKey("$($_.View)|$($_.Key)")) { return $true }
		if ($_.Key -match '(?i)^HKEY_(CURRENT_USER|LOCAL_MACHINE)\\Software\\(WOW6432Node\\)?Envy') { return $true }
		return ($_.Key -match '(?i)envy|shareaza')
	})
}

function Get-RegistryEntriesMock {
	$mock = Read-MockState
	if (-not $mock.ContainsKey('registry') -or $null -eq $mock['registry']) { return @() }
	return @($mock['registry'] | ForEach-Object {
		$view = ''
		if ($_.PSObject.Properties.Name -contains 'View') { $view = [string]$_.View }
		[pscustomobject]@{ Key = [string]$_.Key; Name = [string]$_.Name; Kind = [string]$_.Kind; Data = [string]$_.Data; View = $view }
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
		$files = @()
		try {
			$files = @(Get-ChildItem -LiteralPath $full -Recurse -Force -File -ErrorAction Stop)
		} catch {
			throw "Cannot enumerate watched directory ${full}: $($_.Exception.Message)"
		}
		foreach ($file in $files) {
			$hash = ''
			try {
				$hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
			} catch {
				throw "Cannot read watched file $($file.FullName): $($_.Exception.Message)"
			}
			$entries.Add([pscustomobject]@{ Path = $file.FullName; Size = [int64]$file.Length; Sha256 = $hash })
		}
	}
	# Wrapping List[object] with @() throws "Argument types do not match".
	return @($entries.ToArray())
}

function Get-FileEntriesMock {
	$mock = Read-MockState
	if (-not $mock.ContainsKey('files') -or $null -eq $mock['files']) { return @() }
	return @($mock['files'] | ForEach-Object {
		if ([string]$_.Sha256 -eq '<unreadable>') {
			throw "Cannot read watched file $([string]$_.Path)"
		}
		[pscustomobject]@{ Path = [string]$_.Path; Size = [int64]$_.Size; Sha256 = [string]$_.Sha256 }
	})
}

function Get-MockExports {
	param([string]$Dir)
	$mock = Read-MockState
	if ($mock.ContainsKey('exportFail') -and $mock['exportFail']) {
		throw 'Registry export failed for a watched root. Incomplete snapshot output was discarded.'
	}
	if (-not $mock.ContainsKey('exports') -or $null -eq $mock['exports']) { return @() }
	$written = @()
	foreach ($e in @($mock['exports'])) {
		$file = Join-Path $Dir ([string]$e.File)
		Set-Content -LiteralPath $file -Value 'Windows Registry Editor Version 5.00' -Encoding ASCII
		$written += [pscustomobject]@{ Root = [string]$e.Root; View = [string]$e.View; File = $file }
	}
	return @($written)
}

function Get-EnvyProcessEntries {
	if ($MockStatePath) {
		$mock = Read-MockState
		if (-not $mock.ContainsKey('processes') -or $null -eq $mock['processes']) { return @() }
		return @($mock['processes'] | ForEach-Object {
			[pscustomobject]@{ Id = [int]$_.Id; Path = [string]$_.Path }
		})
	}
	if (-not (Test-IsWindowsHost)) { return @() }
	$found = @()
	try {
		$found = @(Get-Process -Name Envy -ErrorAction Stop | ForEach-Object {
			$path = ''
			try { $path = [string]$_.Path } catch { throw "Cannot read Envy process $($_.Id): $($_.Exception.Message)" }
			if (-not $path) { throw "Cannot determine the executable path for Envy process $($_.Id)." }
			[pscustomobject]@{ Id = [int]$_.Id; Path = $path }
		})
	} catch {
		if ($_.Exception.Message -match 'Cannot find a process|No process') { return @() }
		if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenName*') { return @() }
		throw "Cannot list Envy processes: $($_.Exception.Message)"
	}
	return @($found)
}

function Write-GuardResult([string] $Status, [int] $Code, [string] $Detail) {
	if (-not $SnapshotDir) { return }
	if (-not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return }
	[ordered]@{
		action = $Action
		status = $Status
		exit_code = $Code
		detail = $Detail
		restored_automatically = $false
		exports_sensitive = $true
	} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $SnapshotDir 'guard-result.json') -Encoding UTF8
}

function Get-CurrentState {
	$reg = if ($MockStatePath) { Get-RegistryEntriesMock } else { Get-RegistryEntriesLive }
	$files = if ($MockStatePath) { Get-FileEntriesMock } else { Get-FileEntriesLive }
	$processes = @(Get-EnvyProcessEntries)
	return [pscustomobject]@{
		CapturedUtc = (Get-Date).ToUniversalTime().ToString('o')
		Machine     = [string]$env:COMPUTERNAME
		User        = [string]$env:USERNAME
		Isolation   = [string](Get-IsolationEvidence)
		AllowHostRun = [bool]$AllowHostRun
		Registry    = @($reg | Sort-Object View, Key, Name)
		Files       = @($files | Sort-Object Path)
		Processes   = @($processes | Sort-Object Id)
		Exports     = @()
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
	param([string]$Root, [string]$View)
	return 'restore-' + (($Root -replace '[\\/:*?"<>| ]', '_')) + '-' + $View + '.reg'
}

function ConvertTo-ShortRegistryPath {
	param([string]$Key)
	return ($Key -replace '^HKEY_CURRENT_USER', 'HKCU' -replace '^HKEY_LOCAL_MACHINE', 'HKLM')
}

function Test-LiveRegistryKey {
	param([string]$Root, [string]$Sub, [Microsoft.Win32.RegistryView]$View)
	$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey((Get-RegistryHiveKind -Root $Root), $View)
	try {
		try { $k = $base.OpenSubKey($Sub, $false) } catch {
			throw "Cannot read registry key $Root\$Sub view ${View}: $($_.Exception.Message)"
		}
		if ($null -eq $k) { return $false }
		$k.Dispose()
		return $true
	} finally { $base.Dispose() }
}

function Export-RestoreFiles {
	param([string]$Dir)
	Get-ChildItem -LiteralPath $Dir -Filter 'restore-*.reg' -File -ErrorAction SilentlyContinue | Remove-Item -Force
	if ($MockStatePath) { return @(Get-MockExports -Dir $Dir) }

	$written = @()
	foreach ($view in Get-RegistryViews) {
		$flag = if ($view -eq [Microsoft.Win32.RegistryView]::Registry32) { '/reg:32' } else { '/reg:64' }
		foreach ($t in Get-WatchedRegistryTargets) {
			if (-not (Test-LiveRegistryKey -Root $t.Root -Sub $t.Sub -View $view)) { continue }
			$short = if ($t.Root -eq 'HKEY_CURRENT_USER') { 'HKCU' } else { 'HKLM' }
			$root = "$short\$($t.Sub)"
			$file = Join-Path $Dir (ConvertTo-RegFileName -Root $root -View ([string]$view))
			& reg.exe export $root $file /y $flag *> $null
			if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $file)) {
				throw "Registry export failed for $root view $view. Incomplete snapshot output must not be treated as a backup."
			}
			$written += [pscustomobject]@{ Root = $root; View = [string]$view; File = $file }
		}
	}
	return @($written)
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
	$resolved = [System.IO.Path]::GetFullPath($SnapshotDir)
	if ($resolved -match '(?i)[\\/]artifacts([\\/]|$)') {
		throw 'Snapshot directory must stay outside published artifacts because restore exports contain personal registry data.'
	}

	New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null
	$snapFile = Join-Path $SnapshotDir 'snapshot.json'
	if (-not (Assert-IsolationOrAllowed)) {
		# A refused snapshot must not leave a prior baseline in place: the
		# documented workflow reuses the same directory for each launch.
		if (Test-Path -LiteralPath $snapFile) { Remove-Item -LiteralPath $snapFile -Force }
		Get-ChildItem -LiteralPath $SnapshotDir -Filter 'restore-*.reg' -File -ErrorAction SilentlyContinue | Remove-Item -Force
		Write-GuardResult 'BLOCKED' $script:ExitBlocked 'isolation is unproven'
		exit $script:ExitBlocked
	}
	Write-GuardResult 'NOT_RUN' $script:ExitFail 'snapshot in progress'
	Set-Content -LiteralPath (Join-Path $SnapshotDir 'SENSITIVE-DO-NOT-PUBLISH.txt') -Value 'Restore exports contain personal registry data. Do not upload this directory as a workflow artifact.' -Encoding UTF8
	if (Test-Path -LiteralPath $snapFile) { Remove-Item -LiteralPath $snapFile -Force }
	try {
		$state = Get-CurrentState
		$exports = @(Export-RestoreFiles -Dir $SnapshotDir)
		$state.Exports = @($exports)
		$state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $snapFile -Encoding UTF8
	} catch {
		if (Test-Path -LiteralPath $snapFile) { Remove-Item -LiteralPath $snapFile -Force }
		Get-ChildItem -LiteralPath $SnapshotDir -Filter 'restore-*.reg' -File -ErrorAction SilentlyContinue | Remove-Item -Force
		throw
	}
	Write-Host ("Snapshot written to {0}: {1} registry entries, {2} file entries, {3} restore exports." -f $SnapshotDir, $state.Registry.Count, $state.Files.Count, @($state.Exports).Count)
	Write-GuardResult 'NOT_RUN' $script:ExitPass 'snapshot captured; comparison pending'
	exit $script:ExitPass
}

function Get-EntryView {
	param($Entry)
	if ($null -eq $Entry) { return '' }
	if ($Entry.PSObject.Properties.Name -contains 'View') { return [string]$Entry.View }
	return ''
}

function Find-CoveringExport {
	param($Exports, [string]$Key, [string]$View)
	$short = ConvertTo-ShortRegistryPath -Key $Key
	$best = $null
	foreach ($e in @($Exports)) {
		if ($null -eq $e) { continue }
		if ($View -and [string]$e.View -and ([string]$e.View -ne $View)) { continue }
		$root = [string]$e.Root
		if ($short -eq $root -or $short.StartsWith("$root\", [System.StringComparison]::OrdinalIgnoreCase)) {
			if ($null -eq $best -or $root.Length -gt ([string]$best.Root).Length) { $best = $e }
		}
	}
	return $best
}

function Invoke-Compare {
	if (-not $SnapshotDir) { throw '-SnapshotDir is required for Compare' }
	$snapFile = Join-Path $SnapshotDir 'snapshot.json'
	if (-not (Test-Path -LiteralPath $snapFile)) {
		Write-Host "FAIL: no snapshot at $snapFile. A live test without a pre-run snapshot cannot be trusted."
		if ($SnapshotDir -and -not (Test-Path -LiteralPath $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }
		Write-GuardResult 'NOT_RUN' $script:ExitFail 'compare requested before a snapshot existed'
		exit $script:ExitFail
	}
	if (-not $MockStatePath -and -not (Test-IsWindowsHost)) { throw 'Compare reads the live registry and requires Windows (or -MockStatePath for tests).' }

	Write-GuardResult 'NOT_RUN' $script:ExitFail 'comparison in progress'
	$before = Get-Content -LiteralPath $snapFile -Raw | ConvertFrom-Json
	if ($before.PSObject.Properties.Name -notcontains 'Processes') {
		Write-Host 'FAIL: this snapshot predates process observation. Take a new snapshot before testing.'
		Write-GuardResult 'NOT_RUN' $script:ExitFail 'snapshot predates process observation'
		exit $script:ExitFail
	}
	$after = Get-CurrentState

	$diffs = New-Object System.Collections.Generic.List[object]
	$advisory = New-Object System.Collections.Generic.List[object]

	# Registry diff keyed by View + Key + Name. Key and value-name identity
	# stays case-insensitive; data comparison is case-sensitive.
	$sep = [string][char]0
	$bReg = @{}; foreach ($e in @($before.Registry)) { if ($null -ne $e) { $bReg["$(Get-EntryView $e)$sep$($e.Key)$sep$($e.Name)"] = $e } }
	$aReg = @{}; foreach ($e in @($after.Registry))  { if ($null -ne $e) { $aReg["$(Get-EntryView $e)$sep$($e.Key)$sep$($e.Name)"] = $e } }
	foreach ($id in @(@($bReg.Keys) + @($aReg.Keys) | Select-Object -Unique)) {
		$b = $bReg[$id]; $a = $aReg[$id]
		$change = $null
		if ($null -eq $b) { $change = [pscustomobject]@{ Kind = 'reg-added';   Item = "$($a.Key) [$($a.Name)]"; Before = ''; After = $a.Data; Key = $a.Key; View = (Get-EntryView $a) } }
		elseif ($null -eq $a) { $change = [pscustomobject]@{ Kind = 'reg-removed'; Item = "$($b.Key) [$($b.Name)]"; Before = $b.Data; After = ''; Key = $b.Key; View = (Get-EntryView $b) } }
		elseif ([string]$b.Data -cne [string]$a.Data -or [string]$b.Kind -cne [string]$a.Kind) { $change = [pscustomobject]@{ Kind = 'reg-changed'; Item = "$($a.Key) [$($a.Name)]"; Before = $b.Data; After = $a.Data; Key = $a.Key; View = (Get-EntryView $a) } }
		if ($null -eq $change) { continue }
		if (Test-AdvisoryKey -Key $change.Key) { $advisory.Add($change) } else { $diffs.Add($change) }
	}

	$bProc = @{}; foreach ($e in @($before.Processes)) { if ($null -ne $e) { $bProc["$($e.Id)|$($e.Path)"] = $e } }
	$aProc = @{}; foreach ($e in @($after.Processes)) { if ($null -ne $e) { $aProc["$($e.Id)|$($e.Path)"] = $e } }
	foreach ($id in @(@($bProc.Keys) + @($aProc.Keys) | Select-Object -Unique)) {
		if (-not $bProc.ContainsKey($id)) { $diffs.Add([pscustomobject]@{ Kind = 'process-appeared'; Item = $id; Before = ''; After = $id; Key = ''; View = '' }) }
		elseif (-not $aProc.ContainsKey($id)) { $diffs.Add([pscustomobject]@{ Kind = 'process-disappeared'; Item = $id; Before = $id; After = ''; Key = ''; View = '' }) }
	}

	# Filesystem diff keyed by Path.
	$bFs = @{}; foreach ($e in @($before.Files)) { $bFs[[string]$e.Path] = $e }
	$aFs = @{}; foreach ($e in @($after.Files))  { $aFs[[string]$e.Path] = $e }
	foreach ($id in @(@($bFs.Keys) + @($aFs.Keys) | Select-Object -Unique)) {
		$b = $bFs[$id]; $a = $aFs[$id]
		if ($null -eq $b) { $diffs.Add([pscustomobject]@{ Kind = 'file-added';   Item = $a.Path; Before = ''; After = $a.Sha256; Key = ''; View = '' }) }
		elseif ($null -eq $a) { $diffs.Add([pscustomobject]@{ Kind = 'file-removed'; Item = $b.Path; Before = $b.Sha256; After = ''; Key = ''; View = '' }) }
		elseif ([string]$b.Sha256 -cne [string]$a.Sha256 -or [int64]$b.Size -ne [int64]$a.Size) { $diffs.Add([pscustomobject]@{ Kind = 'file-changed'; Item = $a.Path; Before = $b.Sha256; After = $a.Sha256; Key = ''; View = '' }) }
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
		Write-GuardResult 'PASS' $script:ExitPass 'guarded state unchanged'
		exit $script:ExitPass
	}

	$lines.Add("FAIL: $($diffs.Count) guarded change(s) detected. Treat this run as an isolation failure.")
	$lines.Add('Restore information (review before applying; nothing was restored automatically):')
	$exports = @()
	if ($before.PSObject.Properties.Name -contains 'Exports') { $exports = @($before.Exports) }
	$printed = @{}
	foreach ($d in @($diffs | Where-Object { $_.Key })) {
		$cover = Find-CoveringExport -Exports $exports -Key $d.Key -View $d.View
		if ($null -eq $cover) {
			$lines.Add("  No recorded export covers $($d.Key). Do not delete or import an unrecorded key.")
			continue
		}
		$file = [string]$cover.File
		if ($printed.ContainsKey($file)) { continue }
		$printed[$file] = $true
		if (-not $MockStatePath -and -not (Test-Path -LiteralPath $file)) {
			$lines.Add("  Recorded export is missing: $file. Do not import a different file.")
			continue
		}
		$lines.Add("  reg import `"$file`"")
		$lines.Add("  # Import restores values present in $($cover.Root) view $($cover.View). It does not delete keys created after the snapshot.")
	}
	if (@($diffs | Where-Object { $_.Kind -like 'file-*' }).Count -gt 0) {
		$lines.Add('  Files: restore changed or removed files from backup; delete files listed as file-added only after confirming they belong to the test run.')
	}
	$lines.Add('  Inside a VM, restoring the pre-test checkpoint is preferred over registry surgery.')
	$lines | Set-Content -LiteralPath $report -Encoding UTF8
	$lines | ForEach-Object { Write-Host $_ }
	Write-Host "FAIL: live state changed during the test. Report: $report"
	Write-GuardResult 'FAIL' $script:ExitFail 'guarded state changed'
	exit $script:ExitFail
}

if ($ProbeCanonical) {
	$one = ConvertTo-CanonicalValue -Value @("a`nb") -Kind 'MultiString'
	$two = ConvertTo-CanonicalValue -Value @('a', 'b') -Kind 'MultiString'
	Write-Output $one
	Write-Output $two
	if ($one -ceq $two) { exit $script:ExitFail }
	exit $script:ExitPass
}

try {
	switch ($Action) {
		'CheckIsolation' {
			if (Assert-IsolationOrAllowed) {
				Write-GuardResult 'NOT_RUN' $script:ExitPass 'isolation check complete; comparison pending'
				exit $script:ExitPass
			}
			Write-GuardResult 'BLOCKED' $script:ExitBlocked 'isolation is unproven'
			exit $script:ExitBlocked
		}
		'Snapshot' { Invoke-Snapshot }
		'Compare'  { Invoke-Compare }
	}
} catch {
	Write-Host "FAIL: guard error: $($_.Exception.Message)"
	Write-Host ("FAIL: guard location: {0}" -f $_.InvocationInfo.ScriptLineNumber)
	Write-Host ("FAIL: guard stack: {0}" -f $_.ScriptStackTrace)
	Write-GuardResult 'FAIL' $script:ExitFail 'guard error; see local diagnostics'
	exit $script:ExitFail
}
