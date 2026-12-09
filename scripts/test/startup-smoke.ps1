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
  the run offline and free of first-run dialogs: no auto-connect, UPnP,
  firewall exception or update check. These are ordinary user settings; no
  test mode exists in the product. When elevated with the Windows firewall
  on, it also blocks the tested Envy.exe in both directions for the run. It
  only stops the processes it started.

  When elevated it also records outbound activity per run, attributed to the
  tested process: the names it resolves (DNS-Client operational log) and the
  connections it attempts (Windows Filtering Platform audit, events 5156 and
  5157). It restores both settings afterwards. Every resolved or logged host
  is checked against -ForbiddenHostPattern (default: the lapsed getenvy.com
  domain and the legacy update hosts), and no attempt may leave the runner
  while the firewall rule is in place.

  -Scenario legacy-update-profile seeds VersionCheck\UpdateCheck = 1, as an
  upgraded profile that had automatic update checks on, and checks that Envy
  turns it off without contacting a legacy update host.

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
	[ValidateSet('fresh', 'legacy-update-profile')] [string] $Scenario = 'fresh',
	[string] $ForbiddenHostPattern = '(^|\.)(getenvy\.com|sf\.net|sourceforge\.net)$|^raw\.githubusercontent\.com$',
	[switch] $KeepProfile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$regRoot = 'HKCU:\Software\Envy'
$regKey = 'HKCU:\Software\Envy\Envy'
$mainClass = 'EnvyMainWnd'  # CLIENT_HWND in Envy/Envy.h
$appDataProfile = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'Envy'
$checks = [System.Collections.Generic.List[object]]::new()
$runs = [System.Collections.Generic.List[object]]::new()
$started = [System.Collections.Generic.List[int]]::new()  # every PID this script started
$script:logOffset = 0

# Log lines the seeded settings must prevent, and lines recorded as data:
# with an empty host cache Envy queries discovery services while loading it,
# whether or not it connects.
$forbiddenPattern = 'Firewall setup for|Update: |Connecting to'
$discoveryPattern = 'Querying discovery service|GWebCache transaction'
$urlHostPattern = '\b[a-z][a-z0-9+.-]*://(?<host>[a-z0-9.-]+)'

# Outbound monitoring sources: names resolved for a process, and the
# connections the Windows Filtering Platform permits (5156) or blocks (5157).
$dnsLog = 'Microsoft-Windows-DNS-Client/Operational'
$wfpSubcategory = '{0CCE9226-69AE-11D9-BED3-505054503030}'  # Filtering Platform Connection
$monitor = [ordered]@{ dns = $false; wfp = $false; dns_was_enabled = $true; wfp_previous = $null }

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
[DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr hWnd);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder text, int max);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, System.Text.StringBuilder name, int max);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, uint flags, uint timeout, out IntPtr result);
public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
'@

# Top-level windows of one process: handle, class, title, visible, enabled.
function Get-ProcessWindows([int] $ProcessId) {
	$found = [System.Collections.Generic.List[object]]::new()
	$callback = [EnvySmoke.Win32+EnumWindowsProc] {
		param([IntPtr] $hWnd, [IntPtr] $lParam)
		[uint32] $owner = 0
		[void][EnvySmoke.Win32]::GetWindowThreadProcessId($hWnd, [ref] $owner)
		if ($owner -eq $ProcessId) {
			$text = [System.Text.StringBuilder]::new(256)
			$class = [System.Text.StringBuilder]::new(256)
			[void][EnvySmoke.Win32]::GetWindowText($hWnd, $text, 256)
			[void][EnvySmoke.Win32]::GetClassName($hWnd, $class, 256)
			$found.Add([pscustomobject]@{
					handle = $hWnd; class = $class.ToString(); title = $text.ToString()
					visible = [EnvySmoke.Win32]::IsWindowVisible($hWnd); enabled = [EnvySmoke.Win32]::IsWindowEnabled($hWnd)
				})
		}
		return $true
	}
	[void][EnvySmoke.Win32]::EnumWindows($callback, [IntPtr]::Zero)
	return @($found)
}

function Format-Windows([object[]] $Windows) {
	$shown = @($Windows | Where-Object { $_.visible -or $_.class -eq $mainClass })
	if (-not $shown) { return 'none' }
	return ($shown | ForEach-Object { '"{0}" [{1}{2}{3}]' -f $_.title, $_.class, $(if (-not $_.visible) { ', hidden' } else { '' }), $(if (-not $_.enabled) { ', disabled' } else { '' }) }) -join ' | '
}

function Get-MainWindow([int] $ProcessId) {
	return @(Get-ProcessWindows $ProcessId | Where-Object { $_.class -eq $mainClass -and $_.visible }) | Select-Object -First 1
}

# WM_NULL through SendMessageTimeout with SMTO_ABORTIFHUNG: true when the
# window's thread answers within five seconds.
function Test-Responsive([IntPtr] $Handle) {
	$result = [IntPtr]::Zero
	return [EnvySmoke.Win32]::SendMessageTimeout($Handle, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero, 0x0002, 5000, [ref] $result) -ne [IntPtr]::Zero
}

function Enable-OutboundMonitoring {
	$state = (wevtutil gl $dnsLog 2>$null) -join "`n"
	$monitor.dns_was_enabled = $state -match 'enabled:\s*true'
	wevtutil sl $dnsLog /e:true 2>$null | Out-Null
	$monitor.dns = $LASTEXITCODE -eq 0
	$previous = auditpol /get "/subcategory:$wfpSubcategory" /r 2>$null
	if ($LASTEXITCODE -eq 0) {
		$monitor.wfp_previous = ($previous | ConvertFrom-Csv | Select-Object -First 1).'Inclusion Setting'
		auditpol /set "/subcategory:$wfpSubcategory" /success:enable /failure:enable 2>$null | Out-Null
		$monitor.wfp = $LASTEXITCODE -eq 0
	}
}

function Restore-OutboundMonitoring {
	if ($monitor.dns -and -not $monitor.dns_was_enabled) { wevtutil sl $dnsLog /e:false 2>$null | Out-Null }
	if ($monitor.wfp -and $null -ne $monitor.wfp_previous) {
		$success = if ($monitor.wfp_previous -match 'Success') { 'enable' } else { 'disable' }
		$failure = if ($monitor.wfp_previous -match 'Failure') { 'enable' } else { 'disable' }
		auditpol /set "/subcategory:$wfpSubcategory" "/success:$success" "/failure:$failure" 2>$null | Out-Null
	}
}

function Get-EventField([object] $Record, [string] $Name) {
	$field = @(([xml]$Record.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq $Name }) | Select-Object -First 1
	if ($null -eq $field) { return $null }
	return $field.'#text'
}

# Names resolved by and connections attempted by one run of the tested process.
function Get-RunOutbound([object] $RunInfo) {
	$out = [ordered]@{ dns = @(); connections = @() }
	if ($null -eq $RunInfo -or $null -eq $RunInfo.pid) { return $out }
	if ($monitor.dns) {
		$events = @(Get-WinEvent -FilterHashtable @{ LogName = $dnsLog; Id = 3006; StartTime = $RunInfo.started } -ErrorAction SilentlyContinue |
			Where-Object { $_.ProcessId -eq $RunInfo.pid })
		$out.dns = @($events | ForEach-Object { Get-EventField $_ 'QueryName' } | Where-Object { $_ } |
			ForEach-Object { $_.TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
	}
	if ($monitor.wfp) {
		$events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5156, 5157; StartTime = $RunInfo.started } -ErrorAction SilentlyContinue |
			Where-Object { "$(Get-EventField $_ 'ProcessID')" -eq "$($RunInfo.pid)" })
		$out.connections = @($events | ForEach-Object {
			'{0} {1} {2} {3}:{4}' -f $(if ($_.Id -eq 5156) { 'permitted' } else { 'blocked' }),
				$(if ((Get-EventField $_ 'Direction') -eq '%%14593') { 'outbound' } else { 'inbound' }),
				$(switch (Get-EventField $_ 'Protocol') { '6' { 'tcp' } '17' { 'udp' } default { "proto-$_" } }),
				(Get-EventField $_ 'DestAddress'), (Get-EventField $_ 'DestPort')
		} | Sort-Object -Unique)
	}
	return $out
}

function Test-EnvyLog([int] $Run, [string] $DataDir, [object] $RunInfo) {
	$log = Join-Path $DataDir 'Envy.log'
	if (-not (Test-Path -LiteralPath $log)) {
		Add-Check "run $Run debug log" 'FAIL' "no $log (DebugLog = 1)"
		return
	}
	# Envy appends to one log: look only at the lines of this run.
	$all = @(Get-Content -LiteralPath $log)
	$lines = @($all | Select-Object -Skip $script:logOffset)
	$script:logOffset = $all.Count
	$fatal = @($lines | Select-String -Pattern 'access violation|unhandled exception')
	Add-Check "run $Run debug log" ($(if ($lines.Count -gt 0 -and $fatal.Count -eq 0) { 'PASS' } else { 'FAIL' })) "$($lines.Count) line(s), $($fatal.Count) access-violation or unhandled-exception line(s)"
	$forbidden = @($lines | Select-String -Pattern $forbiddenPattern)
	Add-Check "run $Run no connect, update check or firewall change" ($(if ($forbidden.Count -eq 0) { 'PASS' } else { 'FAIL' })) ("{0} line(s){1}" -f $forbidden.Count, $(if ($forbidden.Count) { ': ' + $forbidden[0].Line.Trim() } else { '' }))
	$report.discovery_queries += @($lines | Select-String -Pattern $discoveryPattern | ForEach-Object { "run ${Run}: " + $_.Line.Trim() })

	# Outbound: every host the run resolved or logged, against the forbidden list.
	$outbound = Get-RunOutbound $RunInfo
	$logHosts = @($lines | Select-String -Pattern $urlHostPattern -AllMatches | ForEach-Object { $_.Matches } |
		ForEach-Object { $_.Groups['host'].Value.ToLowerInvariant() } | Sort-Object -Unique)
	$report.outbound.runs += [ordered]@{ run = $Run; dns = $outbound.dns; log_hosts = $logHosts; connections = $outbound.connections }
	$hosts = @(@($outbound.dns) + $logHosts | Sort-Object -Unique)
	$bad = @($hosts | Where-Object { $_ -match $ForbiddenHostPattern })
	$source = if ($monitor.dns) { "$(@($outbound.dns).Count) resolved name(s) and $($logHosts.Count) logged host(s)" } else { "$($logHosts.Count) logged host(s); DNS not monitored" }
	Add-Check "run $Run no forbidden host" ($(if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' })) $(if ($bad.Count) { "contacted: $($bad -join ', ')" } else { "$source, none matches the forbidden list" })
	if ($ruleAdded -and $monitor.wfp) {
		$escaped = @($outbound.connections | Where-Object { $_ -like 'permitted outbound *' -and $_ -notmatch ' (127\.\d+\.\d+\.\d+|::1):' })
		$blocked = @($outbound.connections | Where-Object { $_ -like 'blocked *' })
		Add-Check "run $Run no traffic left the runner" ($(if ($escaped.Count -eq 0) { 'PASS' } else { 'FAIL' })) $(if ($escaped.Count) { "permitted: $($escaped -join ', ')" } else { "$($blocked.Count) blocked attempt(s), none permitted off the loopback" })
	} else {
		Add-Check "run $Run no traffic left the runner" 'NOT_RUN' 'needs the firewall rule and the Filtering Platform audit (elevated session)'
	}
}

function Invoke-EnvyRun([int] $Index, [string] $Exe, [string] $WorkDir, [string[]] $ShippedDlls) {
	$run = [ordered]@{ index = $Index; pid = $null; started = (Get-Date); startup_seconds = $null; exit_code = $null; close = $null; windows = $null; modules = $null }
	$process = Start-Process -FilePath $Exe -ArgumentList '-nowarn', '-nosplash' -WorkingDirectory $WorkDir -PassThru
	$null = $process.Handle  # keep the handle so ExitCode stays readable
	$run.pid = $process.Id
	$started.Add($process.Id)
	$clock = [Diagnostics.Stopwatch]::StartNew()
	$main = $null
	while ($clock.Elapsed.TotalSeconds -lt $StartupTimeoutSec -and -not $process.HasExited) {
		$main = Get-MainWindow $process.Id
		if ($main) { break }
		Start-Sleep -Milliseconds 500
	}
	if ($process.HasExited) {
		Add-Check "run $Index startup" 'FAIL' ("exited during startup with code 0x{0:X8}" -f $process.ExitCode)
		$run.exit_code = $process.ExitCode
		return $run
	}
	if (-not $main) {
		$run.windows = Format-Windows (Get-ProcessWindows $process.Id)
		Add-Check "run $Index startup" 'FAIL' "no visible $mainClass window after $StartupTimeoutSec s (windows: $($run.windows))"
		$process.Kill()
		[void]$process.WaitForExit(30000)
		return $run
	}
	$run.startup_seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
	Add-Check "run $Index startup" 'PASS' "$mainClass visible after $($run.startup_seconds) s"

	# Stay alive and keep answering window messages for RunSeconds.
	$verdict = 'PASS'
	$detail = "answered WM_NULL every second for $RunSeconds s"
	for ($i = 0; $i -lt $RunSeconds; $i++) {
		Start-Sleep -Seconds 1
		if ($process.HasExited) {
			$verdict = 'FAIL'
			$detail = "exited after {0} s with code 0x{1:X8}" -f $i, $process.ExitCode
			break
		}
		if (-not (Test-Responsive $main.handle)) {
			$verdict = 'FAIL'
			$detail = "no answer to WM_NULL within 5 s after $i s"
			break
		}
	}
	Add-Check "run $Index alive and responsive" $verdict $detail
	if ($process.HasExited) {
		$run.exit_code = $process.ExitCode
		return $run
	}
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

	# Post WM_CLOSE to the main frame itself (CMainWnd::OnClose, no close-mode
	# prompt). Process.CloseMainWindow may pick another window, and it posts
	# nothing when the window is disabled.
	$run.windows = Format-Windows (Get-ProcessWindows $process.Id)
	$posted = [EnvySmoke.Win32]::PostMessage($main.handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
	$run.close = "WM_CLOSE posted: $posted; windows before close: $($run.windows)"
	if (-not $process.WaitForExit($CloseTimeoutSec * 1000)) {
		Add-Check "run $Index clean close" 'FAIL' "still running $CloseTimeoutSec s after WM_CLOSE (posted: $posted; windows before: $($run.windows); after: $(Format-Windows (Get-ProcessWindows $process.Id)))"
		$process.Kill()
		[void]$process.WaitForExit(30000)
		return $run
	}
	$run.exit_code = $process.ExitCode
	Add-Check "run $Index clean close" ($(if ($process.ExitCode -eq 0) { 'PASS' } else { 'FAIL' })) ("exit code 0x{0:X8} after WM_CLOSE" -f $process.ExitCode)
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
$tag = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$work = Join-Path $scratchRoot ("envy-smoke-{0}-{1}" -f $Platform, $tag)
$ruleName = "envy-startup-smoke-$tag"
$ruleAdded = $false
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
	scenario = $Scenario
	data_files = @()
	discovery_queries = @()
	outbound = [ordered]@{ forbidden_host_pattern = $ForbiddenHostPattern; monitor = $monitor; runs = @() }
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
		# legacy-update-profile: an upgraded profile that had update checks on.
		@('VersionCheck', 'UpdateCheck', $(if ($Scenario -eq 'legacy-update-profile') { 1 } else { 0 })),
		@('', 'DebugLog', 1)
	)
	foreach ($s in $seed) { Set-EnvyDword $s[0] $s[1] $s[2] }
	$unseeded = @($seed | Where-Object { (Get-EnvyValue $_[0] $_[1]) -ne $_[2] } | ForEach-Object { "$($_[0])\$($_[1])" })
	Add-Check 'test profile seeded' ($(if ($unseeded.Count -eq 0) { 'PASS' } else { 'FAIL' })) $(if ($unseeded.Count) { "not stored: $($unseeded -join ', ')" } else { "$($seed.Count) offline, dialog-free settings stored" })

	# Keep the tested binary off the network when this session may do so.
	$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
	$firewallOn = $admin -and @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq 'True' }).Count -eq 3
	if ($firewallOn) {
		foreach ($direction in 'Outbound', 'Inbound') {
			New-NetFirewallRule -DisplayName $ruleName -Direction $direction -Program $exe -Action Block | Out-Null
		}
		$ruleAdded = $true
		Add-Check 'network blocked for the tested Envy.exe' 'PASS' "firewall rule $ruleName blocks it in both directions (DNS goes through the system resolver)"
	} else {
		Add-Check 'network blocked for the tested Envy.exe' 'NOT_RUN' $(if ($admin) { 'a Windows firewall profile is off' } else { 'not elevated' })
	}
	if ($admin) { Enable-OutboundMonitoring }
	Add-Check 'outbound monitoring' ($(if ($monitor.dns -and $monitor.wfp) { 'PASS' } else { 'NOT_RUN' })) ("DNS-Client log: {0}; Filtering Platform audit: {1}" -f $(if ($monitor.dns) { 'on' } else { 'off' }), $(if ($monitor.wfp) { 'on' } else { 'off' }))

	# Never start Envy on a profile that might connect or show first-run dialogs.
	if ($unseeded.Count -eq 0) {
		$dataDir = Join-Path $work 'Data'
		$runs.Add((Invoke-EnvyRun 1 $exe $work $shipped))
		$firstFiles = @(if (Test-Path -LiteralPath $dataDir) { Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name } | Sort-Object })
		$report.data_files = $firstFiles
		$smart = Get-EnvyValue 'Settings' 'SmartVersion'
		Add-Check 'settings saved by Envy' ($(if ($null -ne $smart) { 'PASS' } else { 'FAIL' })) "Settings\SmartVersion = $smart after run 1"
		Test-EnvyLog 1 $dataDir $runs[0]
		if ($Scenario -eq 'legacy-update-profile') {
			$update = Get-EnvyValue 'VersionCheck' 'UpdateCheck'
			Add-Check 'legacy update check turned off' ($(if ($update -eq 0) { 'PASS' } else { 'FAIL' })) "VersionCheck\UpdateCheck = $update after run 1 (seeded 1, expected 0)"
		}

		$runs.Add((Invoke-EnvyRun 2 $exe $work $shipped))
		Test-EnvyLog 2 $dataDir $runs[1]
		$auto = Get-EnvyValue 'Connection' 'AutoConnect'
		$secondFiles = @(if (Test-Path -LiteralPath $dataDir) { Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name } })
		$lost = @($firstFiles | Where-Object { $secondFiles -notcontains $_ })
		$persisted = ($auto -eq 0) -and ($lost.Count -eq 0)
		Add-Check 'settings and data persist across restart' ($(if ($persisted) { 'PASS' } else { 'FAIL' })) "AutoConnect = $auto; $($firstFiles.Count) data file(s) from run 1, $($lost.Count) missing after run 2"
		$log = Join-Path $dataDir 'Envy.log'
		if (Test-Path -LiteralPath $log) { Copy-Item -LiteralPath $log -Destination ([IO.Path]::ChangeExtension($ReportPath, '.envy.log')) -Force }
	}
}
finally {
	foreach ($id in $started) {
		$left = Get-Process -Id $id -ErrorAction SilentlyContinue
		if ($left) { $left.Kill() }
	}
	if ($ruleAdded) { Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue }
	Restore-OutboundMonitoring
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
		$outboundRows = @($report.outbound.runs | ForEach-Object {
			"- run $($_.run): resolved $(if (@($_.dns).Count) { @($_.dns) -join ', ' } else { 'none' }); attempts $(if (@($_.connections).Count) { @($_.connections) -join ', ' } else { 'none' })" })
		$summary = @("### Startup smoke test ($Platform, $Scenario): $($report.result)", '', '| Check | Result | Detail |', '| --- | --- | --- |') + $rows +
			@('', 'Outbound activity of the tested process (DNS-Client log, Filtering Platform audit):') + $outboundRows +
			@('', "Discovery queries logged while loading the empty host cache: $(@($report.discovery_queries).Count) (listed in the JSON report).",
				'Startup, responsiveness, clean shutdown and persistence only; not a functional or network test.')
		[IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, ($summary -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
	}
}
if ($report.result -ne 'PASS') { exit 1 }
