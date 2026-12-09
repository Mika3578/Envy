#Requires -Version 7.2
<#
.SYNOPSIS
  Startup smoke test for a staged portable Envy tree: start, stay responsive,
  close cleanly, restart with the same settings. Writes a JSON report.

.DESCRIPTION
  Runs only against a fresh profile. It refuses to start when
  HKCU:\Software\Envy or %APPDATA%\Envy already exists or an Envy process is
  running, so it never reads or changes a real user's profile; on a CI runner
  both are absent. It copies the portable tree to a scratch directory (the
  portable layout keeps Data\ next to Envy.exe) and seeds settings that keep
  the run offline and free of first-run dialogs: no auto-connect, UPnP or
  update check. These are ordinary user settings; no test mode exists in the
  product. It only stops the processes it started.

  Each check is PASS, FAIL or NOT_RUN. The script exits 1 when any check
  fails. A PASS proves startup, responsiveness, clean shutdown and settings
  persistence on this runner only; it is not a functional or network test.

.EXAMPLE
  pwsh scripts/test/startup-smoke.ps1 -PortableDir artifacts/portable -Platform x64 -ReportPath $env:RUNNER_TEMP/startup-smoke.json
#>
param(
	[Parameter(Mandatory)] [string] $PortableDir,
	[Parameter(Mandatory)] [ValidateSet('x64', 'Win32')] [string] $Platform,
	[Parameter(Mandatory)] [string] $ReportPath,
	[int] $StartupTimeoutSec = 90,
	[int] $RunSeconds = 15,
	[int] $CloseTimeoutSec = 90,
	[switch] $KeepProfile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$regRoot = 'HKCU:\Software\Envy'
$regKey = 'HKCU:\Software\Envy\Envy'
$appDataProfile = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'Envy'
$checks = [System.Collections.Generic.List[object]]::new()
$runs = [System.Collections.Generic.List[object]]::new()
$started = [System.Collections.Generic.List[int]]::new()  # every PID this script started

function Add-Check([string] $Name, [string] $Result, [string] $Detail) {
	$checks.Add([ordered]@{ name = $Name; result = $Result; detail = $Detail })
	Write-Host ("{0,-8} {1}: {2}" -f $Result, $Name, $Detail)
}

function Set-EnvyDword([string] $Section, [string] $Name, [int] $Value) {
	$path = if ($Section) { "$regKey\$Section" } else { $regKey }
	# New-Item -Force recreates an existing registry key empty, dropping the
	# values seeded before it: create missing keys only.
	if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
	New-ItemProperty -Path $path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
}

# Log lines that only appear when Envy goes online or changes the firewall.
$networkPattern = 'Querying discovery service|GWebCache transaction|Update: |Firewall setup for|Connecting to'

function Test-EnvyLog([int] $Run, [string] $DataDir) {
	$log = Join-Path $DataDir 'Envy.log'
	if (-not (Test-Path -LiteralPath $log)) {
		Add-Check "run $Run debug log" 'FAIL' "no $log (DebugLog = 1)"
		return
	}
	$lines = @(Get-Content -LiteralPath $log)
	$report["log_lines_run$Run"] = $lines.Count
	$fatal = @($lines | Select-String -Pattern 'access violation|unhandled exception')
	Add-Check "run $Run debug log" ($(if ($lines.Count -gt 0 -and $fatal.Count -eq 0) { 'PASS' } else { 'FAIL' })) "$($lines.Count) line(s), $($fatal.Count) access-violation or unhandled-exception line(s)"
	$online = @($lines | Select-String -Pattern $networkPattern)
	Add-Check "run $Run offline" ($(if ($online.Count -eq 0) { 'PASS' } else { 'FAIL' })) ("{0} network or firewall line(s){1}" -f $online.Count, $(if ($online.Count) { ': ' + ($online[0].Line.Trim()) } else { '' }))
	Copy-Item -LiteralPath $log -Destination ([IO.Path]::ChangeExtension($ReportPath, ".run$Run.envy.log")) -Force
}

function Get-EnvyValue([string] $Section, [string] $Name) {
	$path = if ($Section) { "$regKey\$Section" } else { $regKey }
	$item = Get-ItemProperty -Path $path -Name $Name -ErrorAction SilentlyContinue
	if ($null -eq $item) { return $null }
	return $item.$Name
}

Add-Type -Namespace EnvySmoke -Name Win32 -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder text, int max);
public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
'@

function Get-VisibleWindowTitles([int] $ProcessId) {
	$titles = [System.Collections.Generic.List[string]]::new()
	$callback = [EnvySmoke.Win32+EnumWindowsProc] {
		param([IntPtr] $hWnd, [IntPtr] $lParam)
		[uint32] $owner = 0
		[void][EnvySmoke.Win32]::GetWindowThreadProcessId($hWnd, [ref] $owner)
		if ($owner -eq $ProcessId -and [EnvySmoke.Win32]::IsWindowVisible($hWnd)) {
			$text = [System.Text.StringBuilder]::new(256)
			[void][EnvySmoke.Win32]::GetWindowText($hWnd, $text, 256)
			$titles.Add($text.ToString())
		}
		return $true
	}
	[void][EnvySmoke.Win32]::EnumWindows($callback, [IntPtr]::Zero)
	return @($titles)
}

function Invoke-EnvyRun([int] $Index, [string] $Exe, [string] $WorkDir, [string[]] $ShippedDlls) {
	$run = [ordered]@{ index = $Index; pid = $null; startup_seconds = $null; exit_code = $null; windows = @(); modules = $null }
	$process = Start-Process -FilePath $Exe -ArgumentList '-nowarn', '-nosplash' -WorkingDirectory $WorkDir -PassThru
	$null = $process.Handle  # keep the handle so ExitCode stays readable
	$run.pid = $process.Id
	$started.Add($process.Id)
	$clock = [Diagnostics.Stopwatch]::StartNew()
	while ($clock.Elapsed.TotalSeconds -lt $StartupTimeoutSec -and -not $process.HasExited) {
		$process.Refresh()
		if ($process.MainWindowHandle -ne [IntPtr]::Zero) { break }
		Start-Sleep -Milliseconds 500
	}
	if ($process.HasExited) {
		Add-Check "run $Index startup" 'FAIL' ("exited during startup with code 0x{0:X8}" -f $process.ExitCode)
		$run.exit_code = $process.ExitCode
		return $run
	}
	if ($process.MainWindowHandle -eq [IntPtr]::Zero) {
		$run.windows = Get-VisibleWindowTitles $process.Id
		Add-Check "run $Index startup" 'FAIL' "no main window after $StartupTimeoutSec s (visible windows: $($run.windows -join ' | '))"
		$process.Kill()
		[void]$process.WaitForExit(30000)
		return $run
	}
	$run.startup_seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
	Add-Check "run $Index startup" 'PASS' "main window after $($run.startup_seconds) s"

	# Stay alive and keep answering window messages for RunSeconds.
	$unresponsive = 0
	$verdict = 'PASS'
	$detail = "responsive for $RunSeconds s"
	for ($i = 0; $i -lt $RunSeconds; $i++) {
		Start-Sleep -Seconds 1
		$process.Refresh()
		if ($process.HasExited) {
			$verdict = 'FAIL'
			$detail = "exited after {0} s with code 0x{1:X8}" -f $i, $process.ExitCode
			break
		}
		$unresponsive = if ($process.Responding) { 0 } else { $unresponsive + 1 }
		if ($unresponsive -ge 10) {
			$verdict = 'FAIL'
			$detail = 'not responding for 10 s'
			break
		}
	}
	Add-Check "run $Index alive and responsive" $verdict $detail
	if ($process.HasExited) {
		$run.exit_code = $process.ExitCode
		return $run
	}
	$run.windows = Get-VisibleWindowTitles $process.Id
	$running = Get-EnvyValue 'Settings' 'Running'
	Add-Check "run $Index running flag" ($(if ($running -eq 1) { 'PASS' } else { 'FAIL' })) "Settings\Running = $running while running (expected 1)"

	# First-party DLLs must load from the tested tree, never from elsewhere.
	if ($Platform -eq 'x64') {
		$loaded = @($process.Modules | ForEach-Object { $_.FileName })
		$ours = @($loaded | Where-Object { $ShippedDlls -contains [IO.Path]::GetFileName($_).ToLowerInvariant() })
		$foreign = @($ours | Where-Object { -not $_.StartsWith($WorkDir, [StringComparison]::OrdinalIgnoreCase) })
		$run.modules = @($ours | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object)
		if ($foreign.Count) {
			Add-Check "run $Index DLL origin" 'FAIL' "loaded outside the tested tree: $($foreign -join ', ')"
		} else {
			Add-Check "run $Index DLL origin" 'PASS' "$($ours.Count) shipped DLL(s) loaded, all from the tested tree"
		}
	} else {
		Add-Check "run $Index DLL origin" 'NOT_RUN' 'a 64-bit PowerShell cannot list the modules of a 32-bit process'
	}

	# WM_CLOSE: the same path as closing the main window, without the
	# close-mode prompt of the system menu.
	[void]$process.CloseMainWindow()
	if (-not $process.WaitForExit($CloseTimeoutSec * 1000)) {
		$run.windows = Get-VisibleWindowTitles $process.Id
		Add-Check "run $Index clean close" 'FAIL' "still running $CloseTimeoutSec s after WM_CLOSE (visible windows: $($run.windows -join ' | '))"
		$process.Kill()
		[void]$process.WaitForExit(30000)
		return $run
	}
	$run.exit_code = $process.ExitCode
	Add-Check "run $Index clean close" ($(if ($process.ExitCode -eq 0) { 'PASS' } else { 'FAIL' })) ("exit code 0x{0:X8}" -f $process.ExitCode)
	$running = Get-EnvyValue 'Settings' 'Running'
	Add-Check "run $Index clean-shutdown flag" ($(if ($running -eq 0) { 'PASS' } else { 'FAIL' })) "Settings\Running = $running after exit (expected 0)"
	return $run
}

# --- Refuse anything but a fresh profile -------------------------------------
$source = (Resolve-Path -LiteralPath $PortableDir).Path
if (-not (Test-Path -LiteralPath (Join-Path $source 'Envy.exe'))) { throw "Envy.exe not found in $source" }
if (Test-Path -LiteralPath $regRoot) { throw "Refusing to run: $regRoot exists. Use a fresh machine or CI runner; this test never touches an existing Envy profile." }
if (Test-Path -LiteralPath $appDataProfile) { throw "Refusing to run: $appDataProfile exists." }
if (Get-Process -Name Envy -ErrorAction SilentlyContinue) { throw 'Refusing to run: an Envy process is already running.' }

$scratchRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$work = Join-Path $scratchRoot ("envy-smoke-{0}-{1}" -f $Platform, [Guid]::NewGuid().ToString('N').Substring(0, 8))
Copy-Item -LiteralPath $source -Destination $work -Recurse
$exe = Join-Path $work 'Envy.exe'
$shipped = @(Get-ChildItem -LiteralPath $work -Filter *.dll -File -Recurse | ForEach-Object { $_.Name.ToLowerInvariant() } | Sort-Object -Unique)
$report = [ordered]@{
	tool = 'scripts/test/startup-smoke.ps1'
	platform = $Platform
	runtime_sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
	started_utc = [DateTime]::UtcNow.ToString('o')
	result = 'FAIL'
	checks = $checks
	runs = $runs
	data_files = @()
}

try {
	# Offline, dialog-free first start: ordinary settings, written as DWORDs
	# the way CRegistry stores booleans.
	$seed = @(
		@('Settings', 'FirstRun', 0),
		@('Windows', 'RunWizard', 1),
		@('Windows', 'RunWarnings', 1),
		@('Windows', 'RunPromote', 1),
		@('Connection', 'AutoConnect', 0),
		@('Connection', 'EnableUPnP', 0),
		@('Connection', 'EnableFirewallException', 0),
		@('VersionCheck', 'UpdateCheck', 0),
		@('', 'DebugLog', 1)
	)
	foreach ($s in $seed) { Set-EnvyDword $s[0] $s[1] $s[2] }
	$unseeded = @($seed | Where-Object { (Get-EnvyValue $_[0] $_[1]) -ne $_[2] } | ForEach-Object { "$($_[0])\$($_[1])" })
	Add-Check 'test profile seeded' ($(if ($unseeded.Count -eq 0) { 'PASS' } else { 'FAIL' })) $(if ($unseeded.Count) { "not stored: $($unseeded -join ', ')" } else { "$($seed.Count) offline, dialog-free settings stored" })
	# Never start Envy on a profile that might connect or show first-run dialogs.
	if ($unseeded.Count -eq 0) {
		$runs.Add((Invoke-EnvyRun 1 $exe $work $shipped))
		$dataDir = Join-Path $work 'Data'
		$firstFiles = @(if (Test-Path -LiteralPath $dataDir) { Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name } | Sort-Object })
		$report.data_files = $firstFiles
		$smart = Get-EnvyValue 'Settings' 'SmartVersion'
		Add-Check 'settings saved by Envy' ($(if ($null -ne $smart) { 'PASS' } else { 'FAIL' })) "Settings\SmartVersion = $smart after run 1"
		Test-EnvyLog 1 $dataDir

		$runs.Add((Invoke-EnvyRun 2 $exe $work $shipped))
		Test-EnvyLog 2 $dataDir
		$auto = Get-EnvyValue 'Connection' 'AutoConnect'
		$secondFiles = @(if (Test-Path -LiteralPath $dataDir) { Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name } })
		$lost = @($firstFiles | Where-Object { $secondFiles -notcontains $_ })
		$persisted = ($auto -eq 0) -and ($lost.Count -eq 0)
		Add-Check 'settings and data persist across restart' ($(if ($persisted) { 'PASS' } else { 'FAIL' })) "AutoConnect = $auto; $($firstFiles.Count) data file(s) from run 1, $($lost.Count) missing after run 2"
	}
}
finally {
	foreach ($id in $started) {
		$left = Get-Process -Id $id -ErrorAction SilentlyContinue
		if ($left) { $left.Kill() }
	}
	if (-not $KeepProfile) {
		Remove-Item -LiteralPath $regRoot -Recurse -Force -ErrorAction SilentlyContinue
		Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
	}
	$failed = @($checks | Where-Object { $_.result -eq 'FAIL' })
	$report.result = if ($checks.Count -gt 0 -and $failed.Count -eq 0) { 'PASS' } else { 'FAIL' }
	$report.finished_utc = [DateTime]::UtcNow.ToString('o')
	$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding utf8
	if ($env:GITHUB_STEP_SUMMARY) {
		$rows = $checks | ForEach-Object { "| $($_.name) | $($_.result) | $($_.detail -replace '\|', '/') |" }
		$summary = @("### Startup smoke test ($Platform): $($report.result)", '', '| Check | Result | Detail |', '| --- | --- | --- |') + $rows +
			@('', 'Startup, responsiveness, clean shutdown and persistence only; not a functional or network test.')
		[IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, ($summary -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
	}
}
if ($report.result -ne 'PASS') { exit 1 }
