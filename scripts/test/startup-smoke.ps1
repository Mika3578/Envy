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
  firewall exception or update check, and every supported network and Kad/DHT
  entry point off (Gnutella1/2, eDonkey, DC, BitTorrent DHT and Kad). These
  are ordinary user settings; no test mode exists in the product. When elevated with the Windows firewall
  on, it also blocks the tested Envy.exe in both directions for the run. It
  only stops the processes it started.

  When elevated it also records outbound activity per run, attributed to the
  tested process: the names it resolves (DNS-Client operational log) and the
  connections it attempts (Windows Filtering Platform audit, events 5156 and
  5157). It restores both settings afterwards. Deny-by-default proof requires
  no discovery-bootstrap log lines, no DNS name attributed to the tested process
  on offline scenarios (fresh and legacy update), no logged contact with hosts
  in -ForbiddenHostPattern (default: the lapsed getenvy.com domain and legacy
  update hosts), and no off-loopback connection attempt while the firewall rule
  is in place (including blocked attempts). When DNS or WFP auditing is
  unavailable, those sub-checks are NOT_RUN rather than PASS.

  -Scenario legacy-update-profile seeds VersionCheck\UpdateCheck = 1, as an
  upgraded profile that had automatic update checks on, and checks that Envy
  turns it off without contacting a legacy update host.

  -Scenario private-torrent-lsd opens a private (BEP 27) and a public test
  torrent and sends BEP 14 local service discovery announces for both from
  the loopback, each naming its own loopback listener. The private torrent
  must not connect to a peer it learned through LSD; the public torrent is
  the control that shows the announces reach Envy. Each torrent's tracker is
  a loopback listener too: an announce there shows the torrent was active.
  Opening a torrent connects, so this scenario also lets the loopback peers through (IgnoreOwnIP and
  IgnoreOwnUDP off) and limits the firewall rule to non-loopback addresses.
  Without both a tracker announce from the private torrent and a connection
  from the public one, the result is NOT_RUN.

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
	[ValidateRange(1, [int]::MaxValue)] [int] $RunSeconds = 15,
	[int] $CloseTimeoutSec = 90,
	[ValidateSet('fresh', 'legacy-update-profile', 'private-torrent-lsd')] [string] $Scenario = 'fresh',
	[ValidateRange(1, [int]::MaxValue)] [int] $LsdSeconds = 150,
	[string] $ForbiddenHostPattern = '(^|\.)(getenvy\.com|sf\.net|sourceforge\.net)$|^raw\.githubusercontent\.com$',
	[switch] $CaptureHostedDesktop,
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
$started = [System.Collections.Generic.List[Diagnostics.Process]]::new()
$lsdScenario = $Scenario -eq 'private-torrent-lsd'
$lsdCheck = 'private torrent ignores LSD peers'

# Log lines the seeded settings must prevent, and lines recorded as data:
# with an empty host cache Envy queries discovery services while loading it,
# whether or not it connects. Opening a torrent connects on purpose.
$forbiddenPattern = if ($lsdScenario) { 'Firewall setup for|Update: ' } else { 'Firewall setup for|Update: |Connecting to' }
$forbiddenLabel = if ($lsdScenario) { 'no update check or firewall change' } else { 'no connect, update check or firewall change' }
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

function Set-EnvyString([string] $Section, [string] $Name, [string] $Value) {
	$path = "$regKey\$Section"
	if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
	New-ItemProperty -Path $path -Name $Name -PropertyType String -Value $Value -Force | Out-Null
}

# --- private-torrent-lsd: test torrents, LSD announces, loopback listeners ---
$ascii = [Text.Encoding]::ASCII

function Join-Bytes([object[]] $Parts) {
	$stream = [IO.MemoryStream]::new()
	foreach ($part in $Parts) {
		[byte[]] $bytes = if ($part -is [string]) { $ascii.GetBytes($part) } else { $part }
		$stream.Write($bytes, 0, $bytes.Length)
	}
	return , $stream.ToArray()
}

function ConvertTo-BencodedString([byte[]] $Bytes) { return , (Join-Bytes @("$($Bytes.Length):", $Bytes)) }

# Single-file torrent with keys in byte order and random piece hashes, so no
# peer can ever complete it. Returns the infohash as lowercase hex.
function New-TestTorrent([string] $Path, [string] $Name, [string] $Announce, [bool] $Private) {
	$pieceLength = 262144
	$info = @('d', '6:length', "i$(4 * $pieceLength)e", '4:name', (ConvertTo-BencodedString $ascii.GetBytes($Name)),
		'12:piece length', "i$($pieceLength)e", '6:pieces', (ConvertTo-BencodedString ([Security.Cryptography.RandomNumberGenerator]::GetBytes(20 * 4))))
	if ($Private) { $info += @('7:private', 'i1e') }
	[byte[]] $infoBytes = Join-Bytes ($info + 'e')
	[IO.File]::WriteAllBytes($Path, (Join-Bytes @('d', '8:announce', (ConvertTo-BencodedString $ascii.GetBytes($Announce)), '4:info', $infoBytes, 'e')))
	return [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData($infoBytes)).ToLowerInvariant()
}

function New-LsdAnnounce([string] $InfoHash, [int] $Port) {
	return , $ascii.GetBytes("BT-SEARCH * HTTP/1.1`r`nHost: 239.192.152.143:6771`r`nPort: $Port`r`nInfohash: $InfoHash`r`n`r`n`r`n")
}

# Accept one pending connection and read what the client sends first. A
# tracker request gets an empty peer list; a peer gets nothing and is closed.
function Get-LsdTimeout([Diagnostics.Stopwatch] $Clock, [int] $Limit) {
	return [int][Math]::Clamp(([long]$LsdSeconds * 1000 - $Clock.ElapsedMilliseconds), 0L, [long]$Limit)
}

function Receive-LoopbackConnection([Net.Sockets.TcpListener] $Listener, [bool] $Tracker, [Diagnostics.Stopwatch] $Clock) {
	$client = $Listener.AcceptTcpClient()
	try {
		$stream = $client.GetStream()
		$buffer = [byte[]]::new(4096)
		$count = 0
		try {
			while ($count -lt $buffer.Length) {
				$remaining = Get-LsdTimeout $Clock 3000
				if ($remaining -eq 0) { break }
				$stream.ReadTimeout = $remaining
				$read = $stream.Read($buffer, $count, $buffer.Length - $count)
				if ($read -le 0) { break }
				$count += $read
				if ($Tracker -and $ascii.GetString($buffer, 0, $count).Contains("`r`n`r`n")) { break }
				if (-not $Tracker -and $count -ge 68) { break }
			}
		} catch {
			# Read timeout or reset: keep what arrived.
		}
		if ($Tracker) {
			$body = 'd8:completei0e10:incompletei0e8:intervali1800e5:peers0:e'
			$reply = $ascii.GetBytes("HTTP/1.0 200 OK`r`nContent-Type: text/plain`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body")
			$remaining = Get-LsdTimeout $Clock 3000
			if ($remaining -gt 0) {
				$stream.WriteTimeout = $remaining
				try { $stream.Write($reply, 0, $reply.Length) } catch { }
			}
			$line = ($ascii.GetString($buffer, 0, $count) -split "`r`n")[0]
			return ($line -replace '(?<=[?&]peer_id=)[^&\s]*', '...')
		}
		if ($count -ge 48 -and $ascii.GetString($buffer, 0, 20) -eq "`u{13}BitTorrent protocol") {
			return 'plaintext handshake for ' + [Convert]::ToHexString($buffer, 28, 20).ToLowerInvariant()
		}
		return "$count byte(s), not a plaintext handshake (MSE/PE)"
	} finally {
		$client.Dispose()
	}
}

# Run 1 of private-torrent-lsd, while Envy runs with the private torrent open:
# open the public control over DDE, as the Windows shell does (reopened until
# its tracker sees it; Envy leaves a loaded torrent as is), then announce both
# torrents over LSD every two seconds. Stops when the public control has
# connected and 30 more seconds have passed, or after LsdSeconds. A second
# Envy.exe cannot open it: the running instance only tests a path passed on
# (CMainWnd::OnCopyData calls CEnvyApp::Open with bTest = TRUE).
function Invoke-LsdProbe([Diagnostics.Process] $Process) {
	$udp = [Net.Sockets.UdpClient]::new()
	$clock = [Diagnostics.Stopwatch]::StartNew()
	$nextAnnounce = 0.0
	$nextOpen = 0.0
	$publicAt = $null
	$privateTorrent = $lsd.torrents['private']
	$publicTorrent = $lsd.torrents['public']
	try {
		while ($clock.Elapsed.TotalSeconds -lt $LsdSeconds -and -not $Process.HasExited) {
			$now = $clock.Elapsed.TotalSeconds
			if ($publicTorrent.tracker_requests.Count -eq 0 -and $now -ge $nextOpen) {
				$remaining = Get-LsdTimeout $clock 10000
				if ($remaining -eq 0) { break }
				$lsd.public_opens += "DDE $([EnvySmoke.Dde]::Execute('Envy', 'ENVYFORMAT', $publicTorrent.path, $remaining)) at $([math]::Round($now)) s"
				$nextOpen = $now + 20
			}
			if ($now -ge $nextAnnounce) {
				foreach ($torrent in $privateTorrent, $publicTorrent) {
					$bytes = New-LsdAnnounce $torrent.infohash $torrent.peer_port
					foreach ($port in $lsd.udp_ports) { [void]$udp.Send($bytes, $bytes.Length, '127.0.0.1', $port) }
				}
				$lsd.announce_rounds++
				$nextAnnounce = $now + 2
			}
			foreach ($kind in 'private', 'public') {
				$torrent = $lsd.torrents[$kind]
				while ($clock.Elapsed.TotalSeconds -lt $LsdSeconds -and $lsdListeners["$kind-tracker"].Pending()) {
					$torrent.tracker_requests.Add((Receive-LoopbackConnection $lsdListeners["$kind-tracker"] $true $clock))
				}
				while ($clock.Elapsed.TotalSeconds -lt $LsdSeconds -and $lsdListeners["$kind-peer"].Pending()) {
					$torrent.peer_connections.Add("$([math]::Round($clock.Elapsed.TotalSeconds)) s: " + (Receive-LoopbackConnection $lsdListeners["$kind-peer"] $false $clock))
				}
			}
			if ($null -eq $publicAt -and $publicTorrent.peer_connections.Count) { $publicAt = $clock.Elapsed.TotalSeconds }
			if ($null -ne $publicAt -and ($privateTorrent.peer_connections.Count -or $clock.Elapsed.TotalSeconds -ge $publicAt + 30)) { break }
			Start-Sleep -Milliseconds (Get-LsdTimeout $clock 200)
		}
	} finally {
		$udp.Dispose()
	}
	$lsd.seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
	$lsd.public_first_connection_seconds = if ($null -ne $publicAt) { [math]::Round($publicAt, 1) } else { $null }
}

function Add-LsdCheck {
	$privateTorrent = $lsd.torrents['private']
	$publicTorrent = $lsd.torrents['public']
	$counts = "private: $($privateTorrent.tracker_requests.Count) tracker request(s), $($privateTorrent.peer_connections.Count) LSD peer connection(s); public: $($publicTorrent.tracker_requests.Count) and $($publicTorrent.peer_connections.Count); $($lsd.announce_rounds) announce round(s) in $($lsd.seconds) s"
	if ($privateTorrent.peer_connections.Count) {
		Add-Check $lsdCheck 'FAIL' "the private torrent connected to a peer it learned through LSD ($counts; first: $($privateTorrent.peer_connections[0]))"
	} elseif ($publicTorrent.peer_connections.Count -and $privateTorrent.tracker_requests.Count) {
		Add-Check $lsdCheck 'PASS' "public control connected after $($lsd.public_first_connection_seconds) s; the active private torrent connected to no LSD peer ($counts)"
	} else {
		Add-Check $lsdCheck 'NOT_RUN' "inconclusive: needs a tracker request from the private torrent and an LSD connection from the public control ($counts)"
	}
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

# DDE client for Envy's DDE server (service "Envy", topic "ENVYFORMAT"), which
# opens a file in the running instance as the Windows shell does.
Add-Type -Namespace EnvySmoke -Name Dde -MemberDefinition @'
public delegate IntPtr DdeCallback(uint type, uint format, IntPtr conv, IntPtr hsz1, IntPtr hsz2, IntPtr data, IntPtr data1, IntPtr data2);
[DllImport("user32.dll")] static extern uint DdeInitializeW(ref uint instance, DdeCallback callback, uint flags, uint reserved);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr DdeCreateStringHandleW(uint instance, string text, int codePage);
[DllImport("user32.dll")] static extern bool DdeFreeStringHandle(uint instance, IntPtr hsz);
[DllImport("user32.dll")] static extern IntPtr DdeConnect(uint instance, IntPtr service, IntPtr topic, IntPtr context);
[DllImport("user32.dll")] static extern IntPtr DdeClientTransaction(byte[] data, uint length, IntPtr conv, IntPtr item, uint format, uint type, uint timeout, out uint result);
[DllImport("user32.dll")] static extern bool DdeDisconnect(IntPtr conv);
[DllImport("user32.dll")] static extern uint DdeGetLastError(uint instance);
[DllImport("user32.dll")] static extern bool DdeUninitialize(uint instance);
static readonly DdeCallback Ignore = (type, format, conv, hsz1, hsz2, data, data1, data2) => IntPtr.Zero;
public static string Execute(string service, string topic, string command, uint timeoutMs) {
	uint instance = 0;
	uint error = DdeInitializeW(ref instance, Ignore, 0x10 /* APPCMD_CLIENTONLY */, 0);
	if (error != 0) return "DdeInitialize error 0x" + error.ToString("X");
	IntPtr hszService = DdeCreateStringHandleW(instance, service, 1200 /* CP_WINUNICODE */);
	IntPtr hszTopic = DdeCreateStringHandleW(instance, topic, 1200);
	try {
		IntPtr conv = DdeConnect(instance, hszService, hszTopic, IntPtr.Zero);
		if (conv == IntPtr.Zero) return "DdeConnect error 0x" + DdeGetLastError(instance).ToString("X");
		try {
			// Envy copies the bytes as they come: send the terminating null.
			byte[] data = System.Text.Encoding.Unicode.GetBytes(command + "\0");
			uint result;
			IntPtr done = DdeClientTransaction(data, (uint)data.Length, conv, IntPtr.Zero, 0, 0x4050 /* XTYP_EXECUTE */, timeoutMs, out result);
			return done != IntPtr.Zero ? "accepted" : "DdeClientTransaction error 0x" + DdeGetLastError(instance).ToString("X");
		} finally {
			DdeDisconnect(conv);
		}
	} finally {
		DdeFreeStringHandle(instance, hszService);
		DdeFreeStringHandle(instance, hszTopic);
		DdeUninitialize(instance);
	}
}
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
	if ($LASTEXITCODE -eq 0 -and $state -match '(?m)^\s*enabled:\s*(true|false)\s*$') {
		$monitor.dns_was_enabled = $Matches[1] -eq 'true'
		$monitor.dns = $monitor.dns_was_enabled
		if (-not $monitor.dns) {
			wevtutil sl $dnsLog /e:true 2>$null | Out-Null
			$monitor.dns = $LASTEXITCODE -eq 0
		}
	}
	$previous = auditpol /get "/subcategory:$wfpSubcategory" /r 2>$null
	if ($LASTEXITCODE -eq 0) {
		$setting = $previous | ConvertFrom-Csv | Select-Object -First 1 -ExpandProperty 'Inclusion Setting' -ErrorAction SilentlyContinue
		if ($setting -in 'No Auditing', 'Success', 'Failure', 'Success and Failure') {
			$monitor.wfp_previous = $setting
			auditpol /set "/subcategory:$wfpSubcategory" /success:enable /failure:enable 2>$null | Out-Null
			$monitor.wfp = $LASTEXITCODE -eq 0
		}
	}
}

function Restore-OutboundMonitoring {
	if ($monitor.dns -and -not $monitor.dns_was_enabled) {
		try {
			wevtutil sl $dnsLog /e:false 2>$null | Out-Null
			if ($LASTEXITCODE -ne 0) { throw "wevtutil exited with $LASTEXITCODE" }
		} catch { Add-Check 'restore DNS log' 'FAIL' $_.Exception.Message }
	}
	if ($monitor.wfp -and $null -ne $monitor.wfp_previous) {
		$success = if ($monitor.wfp_previous -match 'Success') { 'enable' } else { 'disable' }
		$failure = if ($monitor.wfp_previous -match 'Failure') { 'enable' } else { 'disable' }
		try {
			auditpol /set "/subcategory:$wfpSubcategory" "/success:$success" "/failure:$failure" 2>$null | Out-Null
			if ($LASTEXITCODE -ne 0) { throw "auditpol exited with $LASTEXITCODE" }
		} catch { Add-Check 'restore audit policy' 'FAIL' $_.Exception.Message }
	}
}

function Get-EventField([object] $Record, [string] $Name) {
	$field = @(([xml]$Record.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq $Name }) | Select-Object -First 1
	if ($null -eq $field) { return $null }
	return $field.'#text'
}

function Get-SmokeEvents([hashtable] $Filter) {
	Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop
}

function Read-SmokeEvents([hashtable] $Filter, [string] $Source) {
	try {
		Get-SmokeEvents $Filter
	} catch {
		# An empty query is the expected result for offline startup.
		if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
			# Setup flags also control restoration, so keep read status separate.
			$script:readable[$Source] = $false
			Add-Check "read $Source events" 'FAIL' $_.Exception.Message
		}
	}
}

# Names resolved by and connections attempted by one run of the tested process.
function Get-RunOutbound([object] $RunInfo) {
	$script:readable = @{ dns = $monitor.dns; wfp = $monitor.wfp }
	$out = [ordered]@{ dns = @(); connections = @() }
	if ($null -eq $RunInfo -or $null -eq $RunInfo.pid) {
		$script:readable = @{ dns = $false; wfp = $false }
		return $out
	}
	if ($monitor.dns) {
		$events = @(Read-SmokeEvents @{ LogName = $dnsLog; Id = 3006; StartTime = $RunInfo.started } 'dns' |
			Where-Object { $_.ProcessId -eq $RunInfo.pid })
		$out.dns = @($events | ForEach-Object { Get-EventField $_ 'QueryName' } | Where-Object { $_ } |
			ForEach-Object { $_.TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
	}
	if ($monitor.wfp) {
		$events = @(Read-SmokeEvents @{ LogName = 'Security'; Id = 5156, 5157; StartTime = $RunInfo.started } 'wfp' |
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

function Test-IsLocalDnsName([string] $Name) {
	$n = $Name.TrimEnd('.').ToLowerInvariant()
	return $n -in @('localhost', '127.0.0.1', '::1')
}

function Test-ConnectionIsLoopback([string] $ConnectionSummary) {
	return $ConnectionSummary -match ' (127\.\d+\.\d+\.\d+|::1):'
}


$script:screenshots = [System.Collections.Generic.List[string]]::new()

function Save-SmokeScreenshot([string] $Label) {
	if (-not $CaptureHostedDesktop -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { return }
	$dir = Split-Path -Parent $ReportPath
	if (-not $dir) { $dir = (Get-Location).Path }
	$safe = ($Label -replace '[^A-Za-z0-9._-]', '_')
	$path = Join-Path $dir (([IO.Path]::GetFileNameWithoutExtension($ReportPath)) + "-$safe.png")
	$bmp = $null
	$graphics = $null
	try {
		Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
		Add-Type -AssemblyName System.Drawing -ErrorAction Stop
		$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
		if ($bounds.Width -lt 1 -or $bounds.Height -lt 1) { throw 'no interactive desktop bounds' }
		$bmp = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
		$graphics = [System.Drawing.Graphics]::FromImage($bmp)
		$graphics.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
		$black = $true
		for ($x = 0; $x -lt $bounds.Width -and $black; $x += [Math]::Max(1, [int]($bounds.Width / 8))) {
			for ($y = 0; $y -lt $bounds.Height -and $black; $y += [Math]::Max(1, [int]($bounds.Height / 8))) {
				$pixel = $bmp.GetPixel([Math]::Min($x, $bounds.Width - 1), [Math]::Min($y, $bounds.Height - 1))
				if ($pixel.R -gt 8 -or $pixel.G -gt 8 -or $pixel.B -gt 8) { $black = $false }
			}
		}
		$bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
		$script:screenshots.Add([IO.Path]::GetFileName($path))
		if ($black) {
			Add-Check "screenshot $Label" 'NOT_RUN' 'capture was black; window checks remain the observation'
		}
		return $path
	} catch {
		Add-Check "screenshot $Label" 'NOT_RUN' $_.Exception.Message
		return $null
	} finally {
		if ($graphics) { $graphics.Dispose() }
		if ($bmp) { $bmp.Dispose() }
	}
}

function Test-EnvyLog([int] $Run, [string] $DataDir, [object] $RunInfo) {
	$log = Join-Path $DataDir 'Envy.log'
	if (-not (Test-Path -LiteralPath $log)) {
		Add-Check "run $Run debug log" 'FAIL' "no $log (DebugLog = 1)"
		return
	}
	# Each run starts with a fresh log. Include the rotated file, if any.
	$lines = @(
		if (Test-Path -LiteralPath "$log.old") { Get-Content -LiteralPath "$log.old" }
		Get-Content -LiteralPath $log
	)
	$fatal = @($lines | Select-String -Pattern 'access violation|unhandled exception')
	Add-Check "run $Run debug log" ($(if ($lines.Count -gt 0 -and $fatal.Count -eq 0) { 'PASS' } else { 'FAIL' })) "$($lines.Count) line(s), $($fatal.Count) access-violation or unhandled-exception line(s)"
	$forbidden = @($lines | Select-String -Pattern $forbiddenPattern)
	Add-Check "run $Run $forbiddenLabel" ($(if ($forbidden.Count -eq 0) { 'PASS' } else { 'FAIL' })) ("{0} line(s){1}" -f $forbidden.Count, $(if ($forbidden.Count) { ': ' + $forbidden[0].Line.Trim() } else { '' }))
	$discoveryLines = @($lines | Select-String -Pattern $discoveryPattern)
	Add-Check "run $Run no discovery bootstrap" ($(if ($discoveryLines.Count -eq 0) { 'PASS' } else { 'FAIL' })) ("{0} line(s){1}" -f $discoveryLines.Count, $(if ($discoveryLines.Count) { ': ' + $discoveryLines[0].Line.Trim() } else { '' }))
	$report.discovery_queries += @($discoveryLines | ForEach-Object { "run ${Run}: " + $_.Line.Trim() })

	$outbound = Get-RunOutbound $RunInfo
	$logHosts = @($lines | Select-String -Pattern $urlHostPattern -AllMatches | ForEach-Object { $_.Matches } |
		ForEach-Object { $_.Groups['host'].Value.ToLowerInvariant() } | Sort-Object -Unique)
	$report.outbound.runs += [ordered]@{ run = $Run; dns = $outbound.dns; log_hosts = $logHosts; connections = $outbound.connections }
	$hosts = @(@($outbound.dns) + $logHosts | Sort-Object -Unique)
	$bad = @($hosts | Where-Object { $_ -match $ForbiddenHostPattern })
	Add-Check "run $Run no legacy privacy hosts" ($(if ($bad.Count) { 'FAIL' } elseif ($readable.dns) { 'PASS' } else { 'NOT_RUN' })) $(if ($bad.Count) { "contacted: $($bad -join ', ')" } else { 'none matches the forbidden list' })
	$externalLogHosts = @($logHosts | Where-Object { -not (Test-IsLocalDnsName $_) -and $_ -notmatch '^127\.\d+\.\d+\.\d+$' })
	Add-Check "run $Run no logged external URL host" ($(if ($externalLogHosts.Count -eq 0) { 'PASS' } else { 'FAIL' })) $(if ($externalLogHosts.Count) { $externalLogHosts -join ', ' } else { 'none outside loopback or localhost' })

	$offLoop = @()
	$offLoopDetail = 'needs the firewall rule and the Filtering Platform audit (elevated session)'
	if ($ruleAdded -and $readable.wfp) {
		$offLoop = @($outbound.connections | Where-Object { -not (Test-ConnectionIsLoopback $_) })
		$offLoopDetail = if ($offLoop.Count) { "attempts: $($offLoop -join '; ')" } else { 'only loopback connection attempts recorded' }
	}
	Add-Check "run $Run no off-loopback attempts" $(if (-not $ruleAdded -or -not $readable.wfp) { 'NOT_RUN' } elseif ($offLoop.Count -eq 0) { 'PASS' } else { 'FAIL' }) $offLoopDetail

	if (-not $readable.dns) {
		Add-Check "run $Run deny-by-default DNS" 'NOT_RUN' 'DNS-Client operational log unavailable'
	} elseif (-not $lsdScenario) {
		$dnsCount = @($outbound.dns).Count
		$dnsDetail = if ($dnsCount) { "resolved: $($outbound.dns -join ', ')" } else { 'no DNS query attributed to the tested process' }
		Add-Check "run $Run deny-by-default DNS" ($(if ($dnsCount -eq 0) { 'PASS' } else { 'FAIL' })) $dnsDetail
	} else {
		$foreignDns = @($outbound.dns | Where-Object { -not (Test-IsLocalDnsName $_) })
		$unexpected = @($foreignDns | Where-Object { $_ -match '\.' -or $_ -ne [Net.Dns]::GetHostName() })
		if ($unexpected.Count) {
			Add-Check "run $Run deny-by-default DNS" 'FAIL' "unexpected DNS lookup(s): $($unexpected -join ', ')"
		} elseif ($foreignDns.Count -and $discoveryLines.Count -eq 0 -and $ruleAdded -and $readable.wfp -and $offLoop.Count -eq 0) {
			Add-Check "run $Run deny-by-default DNS" 'PASS' 'only the runner hostname was resolved, with no off-loopback attempts'
		} elseif ($foreignDns.Count) {
			Add-Check "run $Run deny-by-default DNS" 'NOT_RUN' 'runner hostname resolved, off-loopback isolation inconclusive'
		} else {
			Add-Check "run $Run deny-by-default DNS" 'PASS' 'no external FQDN DNS query attributed to the tested process'
		}
	}
}

function Get-SmokeModulePaths([Diagnostics.Process] $Process) {
	if ($Platform -eq 'Win32' -and [Environment]::Is64BitProcess) {
		$host32 = Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
		if (-not (Test-Path -LiteralPath $host32)) { return }
		$processId = $Process.Id
		$paths = & $host32 -NoProfile -NonInteractive -Command "try { (Get-Process -Id $processId -ErrorAction Stop).Modules | ForEach-Object { `$_.FileName } } catch { exit 2 }"
		if ($LASTEXITCODE -eq 0) { $paths }
		return
	}
	try {
		$Process.Modules | ForEach-Object { $_.FileName }
	} catch {
		# An unavailable module list is recorded by the caller.
	}
}

function Stop-SmokeProcess([Diagnostics.Process] $Process) {
	try {
		if ($Process.HasExited) { return }
		Add-Check 'forced termination' 'FAIL' "Envy process $($Process.Id) did not exit cleanly"
		[void](Save-SmokeScreenshot "forced-kill-$($Process.Id)")
		$Process.Kill()
		if (-not $Process.WaitForExit(30000)) {
			Add-Check 'process cleanup' 'FAIL' "Envy process $($Process.Id) remained alive after termination"
		}
	} catch {
		Add-Check 'process cleanup' 'FAIL' "Could not terminate Envy process $($Process.Id)"
	}
}

function Invoke-EnvyRun([int] $Index, [string] $Exe, [string] $WorkDir, [string[]] $ShippedDlls, [string[]] $Arguments = @(), [scriptblock] $WhileRunning = $null) {
	$run = [ordered]@{ index = $Index; pid = $null; started = (Get-Date); startup_seconds = $null; exit_code = $null; close = $null; windows = $null; modules = $null }
	$process = Start-Process -FilePath $Exe -ArgumentList (@('-nowarn', '-nosplash') + $Arguments) -WorkingDirectory $WorkDir -PassThru
	$started.Add($process)
	$null = $process.Handle  # keep the handle so ExitCode stays readable
	$run.pid = $process.Id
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
		[void](Save-SmokeScreenshot "run-$Index-missing-window")
		Stop-SmokeProcess $process
		return $run
	}
	$run.startup_seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
	Add-Check "run $Index startup" 'PASS' "$mainClass visible after $($run.startup_seconds) s"
	if ($Index -eq 1) { [void](Save-SmokeScreenshot "run-$Index-main-window") }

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
			[void](Save-SmokeScreenshot "run-$Index-unresponsive")
			break
		}
	}
	Add-Check "run $Index alive and responsive" $verdict $detail
	if ($WhileRunning -and -not $process.HasExited) {
		& $WhileRunning $process
		$alive = (-not $process.HasExited) -and (Test-Responsive $main.handle)
		Add-Check "run $Index alive and responsive after the scenario" ($(if ($alive) { 'PASS' } else { 'FAIL' })) $(if ($process.HasExited) { "exited with code 0x{0:X8}" -f $process.ExitCode } elseif ($alive) { 'answered WM_NULL' } else { 'no answer to WM_NULL within 5 s' })
	}
	if ($process.HasExited) {
		$run.exit_code = $process.ExitCode
		return $run
	}
	$running = Get-EnvyValue 'Settings' 'Running'
	Add-Check "run $Index running flag" ($(if ($running -eq 1) { 'PASS' } else { 'FAIL' })) "Settings\Running = $running while running (expected 1)"

	$loaded = @(Get-SmokeModulePaths $process)
	$ours = @($loaded | Where-Object { $_ -and $ShippedDlls -contains [IO.Path]::GetFileName($_).ToLowerInvariant() })
	if (-not $ours.Count) {
		Add-Check "run $Index DLL origin" 'NOT_RUN' 'no shipped DLL path was observed'
	} else {
		$tree = $WorkDir.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
		$foreign = @($ours | Where-Object { -not $_.StartsWith($tree, [StringComparison]::OrdinalIgnoreCase) })
		$run.modules = @($ours | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object)
		if ($foreign.Count) {
			Add-Check "run $Index DLL origin" 'FAIL' 'a shipped DLL loaded outside the tested tree'
		} else {
			Add-Check "run $Index DLL origin" 'PASS' "$($ours.Count) shipped DLL(s) loaded from the tested tree"
		}
	}

	# Post WM_CLOSE to the main frame itself (CMainWnd::OnClose, no close-mode
	# prompt). Process.CloseMainWindow may pick another window, and it posts
	# nothing when the window is disabled.
	$run.windows = Format-Windows (Get-ProcessWindows $process.Id)
	$posted = [EnvySmoke.Win32]::PostMessage($main.handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
	$run.close = "WM_CLOSE posted: $posted; windows before close: $($run.windows)"
	if (-not $process.WaitForExit($CloseTimeoutSec * 1000)) {
		Add-Check "run $Index clean close" 'FAIL' "still running $CloseTimeoutSec s after WM_CLOSE (posted: $posted; windows before: $($run.windows); after: $(Format-Windows (Get-ProcessWindows $process.Id)))"
		[void](Save-SmokeScreenshot "run-$Index-close-timeout")
		Stop-SmokeProcess $process
		return $run
	}
	$run.exit_code = $process.ExitCode
	Add-Check "run $Index clean close" ($(if ($process.ExitCode -eq 0) { 'PASS' } else { 'FAIL' })) ("exit code 0x{0:X8} after WM_CLOSE" -f $process.ExitCode)
	$running = Get-EnvyValue 'Settings' 'Running'
	Add-Check "run $Index clean-shutdown flag" ($(if ($running -eq 0) { 'PASS' } else { 'FAIL' })) "Settings\Running = $running after exit (expected 0)"
	return $run
}

function Assert-FreshProfile {
	if (Test-Path -LiteralPath $regRoot) { throw 'Refusing to run with an existing registry profile.' }
	if (Test-Path -LiteralPath $appDataProfile) { throw 'Refusing to run with an existing application data profile.' }
	if (Get-Process -Name Envy -ErrorAction SilentlyContinue) { throw 'Refusing to run while Envy is running.' }
}

function Test-SavedCache([string] $Path) {
	return (Test-Path -LiteralPath $Path -PathType Leaf) -and (Get-Item -LiteralPath $Path).Length -gt 0
}

function Get-SmokeProfileOwner {
	Get-ItemPropertyValue -LiteralPath $regRoot -Name SmokeOwner
}

function Remove-SmokeProfile {
	if (-not $ownsProfile) { return }
	try {
		if ((Get-SmokeProfileOwner) -ne $tag -or
			(Get-Process -Name Envy -ErrorAction SilentlyContinue)) { throw 'Profile ownership is uncertain. Leaving the key intact.' }
		Remove-Item -LiteralPath $regRoot -Recurse -Force
	} catch { Add-Check 'profile cleanup' 'FAIL' $_.Exception.Message }
}

function Remove-SmokeFirewallRule([string] $Name) {
	Remove-NetFirewallRule -Name $Name -ErrorAction Stop
}

function Remove-SmokeRules {
	foreach ($rule in $createdRules) {
		try { Remove-SmokeFirewallRule $rule.Name }
		catch { Add-Check 'firewall cleanup' 'FAIL' $_.Exception.Message }
	}
}

function Get-ScenarioResult([bool] $Complete, [string] $Shutdown) {
	if (-not $Complete -or $Shutdown -ne 'PASS' -or @($checks | Where-Object result -eq 'FAIL').Count) { return 'FAIL' }
	if ($lsdScenario -and -not @($checks | Where-Object { $_.name -eq $lsdCheck -and $_.result -eq 'PASS' })) { return 'NOT_RUN' }
	return 'PASS'
}

$scratchRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$tag = [Guid]::NewGuid().ToString('N')
$work = Join-Path $scratchRoot ("envy-smoke-{0}-{1}" -f $Platform, $tag)
$ruleName = "envy-startup-smoke-$tag"
$ruleAdded = $false
$createdRules = @()
$ownsWork = $false
$ownsProfile = $false
$completed = $false
$report = [ordered]@{
	tool = 'scripts/test/startup-smoke.ps1'
	platform = $Platform
	runtime_sha256 = $null
	started_utc = [DateTime]::UtcNow.ToString('o')
	result = 'FAIL'
	checks = $checks
	runs = $runs
	scenario = $Scenario
	data_files = @()
	discovery_queries = @()
	outbound = [ordered]@{ forbidden_host_pattern = $ForbiddenHostPattern; monitor = $monitor; runs = @() }
}
$lsd = [ordered]@{ udp_ports = @(); torrents = [ordered]@{}; public_opens = @(); announce_rounds = 0; seconds = 0; public_first_connection_seconds = $null }
$lsdListeners = @{}
if ($lsdScenario) { $report.lsd = $lsd }

try {
	$source = (Resolve-Path -LiteralPath $PortableDir).Path
	Assert-FreshProfile
	New-Item -ItemType Directory -Path $work | Out-Null
	$ownsWork = $true
	Get-ChildItem -LiteralPath $source -Force | Copy-Item -Destination $work -Recurse
	$exe = Join-Path $work 'Envy.exe'
	$report.runtime_sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
	$shipped = @(Get-ChildItem -LiteralPath $work -Filter *.dll -File -Recurse | ForEach-Object { $_.Name.ToLowerInvariant() } | Sort-Object -Unique)
	$dataDir = Join-Path $work 'Data'
	$cache = Join-Path $dataDir 'HostCache.dat'
	if (Test-Path -LiteralPath $cache) { throw 'Portable tree already contains a host cache.' }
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
		@('Gnutella1', 'EnableAlways', 0),
		@('Gnutella2', 'EnableAlways', 0),
		@('eDonkey', 'EnableAlways', 0),
		@('eDonkey', 'EnableKad', 0),
		@('DC', 'EnableAlways', 0),
		@('BitTorrent', 'EnableDHT', 0),
		# legacy-update-profile: an upgraded profile that had update checks on.
		@('VersionCheck', 'UpdateCheck', $(if ($Scenario -eq 'legacy-update-profile') { 1 } else { 0 })),
		@('', 'DebugLog', 1)
	)
	if ($lsdScenario) {
		# One loopback listener per torrent tracker and per LSD peer, then a
		# free port for Envy itself: a source on Envy's own port is rejected.
		foreach ($name in 'private-tracker', 'private-peer', 'public-tracker', 'public-peer') {
			$lsdListeners[$name] = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
			$lsdListeners[$name].Start()
		}
		$free = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 0)
		$free.Start()
		$inPort = $free.LocalEndpoint.Port
		$free.Stop()
		$lsd.udp_ports = @(6771, $inPort)  # the BEP 14 port and Envy's own UDP port
		$lsdDir = Join-Path $work 'lsd-test'
		foreach ($dir in 'Incomplete', 'Downloads', 'Torrents') { New-Item -ItemType Directory -Path (Join-Path $lsdDir $dir) -Force | Out-Null }
		foreach ($kind in 'private', 'public') {
			$path = Join-Path $lsdDir "envy-lsd-$kind.torrent"
			$trackerPort = $lsdListeners["$kind-tracker"].LocalEndpoint.Port
			$lsd.torrents[$kind] = [ordered]@{
				path = $path
				infohash = New-TestTorrent $path "envy-lsd-$kind-$tag.bin" "http://127.0.0.1:$trackerPort/announce" ($kind -eq 'private')
				tracker_port = $trackerPort
				peer_port = $lsdListeners["$kind-peer"].LocalEndpoint.Port
				tracker_requests = [System.Collections.Generic.List[string]]::new()
				peer_connections = [System.Collections.Generic.List[string]]::new()
			}
		}
		$seed += @(
			@('Connection', 'InPort', $inPort),
			@('Connection', 'RandomPort', 0),
			# Loopback peers count as this host's own address otherwise.
			@('Connection', 'IgnoreOwnIP', 0),
			@('Connection', 'IgnoreOwnUDP', 0),
			@('Downloads', 'ShowMonitorURLs', 0),
			@('Downloads', 'IncompletePath', (Join-Path $lsdDir 'Incomplete')),
			@('Downloads', 'CompletePath', (Join-Path $lsdDir 'Downloads')),
			@('Downloads', 'TorrentPath', (Join-Path $lsdDir 'Torrents'))
		)
	}
	# Staging can take time. Claim a fresh key without overwriting an existing one.
	Assert-FreshProfile
	New-Item -Path $regRoot -ErrorAction Stop | Out-Null
	New-ItemProperty -LiteralPath $regRoot -Name SmokeOwner -PropertyType String -Value $tag | Out-Null
	$ownsProfile = $true
	foreach ($s in $seed) { if ($s[2] -is [string]) { Set-EnvyString $s[0] $s[1] $s[2] } else { Set-EnvyDword $s[0] $s[1] $s[2] } }
	$unseeded = @($seed | Where-Object { (Get-EnvyValue $_[0] $_[1]) -ne $_[2] } | ForEach-Object { "$($_[0])\$($_[1])" })
	Add-Check 'test profile seeded' ($(if ($unseeded.Count -eq 0) { 'PASS' } else { 'FAIL' })) $(if ($unseeded.Count) { "not stored: $($unseeded -join ', ')" } else { "$($seed.Count) offline, dialog-free settings stored" })

	# Keep the tested binary off the network when this session may do so.
	$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
	$firewallOn = $admin -and @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -eq 'True' }).Count -eq 3
	if ($firewallOn) {
		# The LSD scenario talks to Envy over the loopback only.
		$remote = if ($lsdScenario) { @('1.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255', '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') } else { @('Any') }
		foreach ($direction in 'Outbound', 'Inbound') {
			$createdRules += New-NetFirewallRule -DisplayName $ruleName -Direction $direction -Program $exe -RemoteAddress $remote -Action Block
		}
		$ruleAdded = $true
		Add-Check 'network blocked for the tested Envy.exe' 'PASS' ("firewall rule $ruleName blocks it in both directions{0} (DNS goes through the system resolver)" -f $(if ($lsdScenario) { ' for every non-loopback address' } else { '' }))
	} else {
		Add-Check 'network blocked for the tested Envy.exe' 'NOT_RUN' $(if ($admin) { 'a Windows firewall profile is off' } else { 'not elevated' })
	}
	if ($admin) { Enable-OutboundMonitoring }
	Add-Check 'outbound monitoring' ($(if ($monitor.dns -and $monitor.wfp) { 'PASS' } else { 'NOT_RUN' })) ("DNS-Client log: {0}; Filtering Platform audit: {1}" -f $(if ($monitor.dns) { 'on' } else { 'off' }), $(if ($monitor.wfp) { 'on' } else { 'off' }))

	# Never start Envy on a profile that might connect or show first-run dialogs.
	if ($unseeded.Count -eq 0) {
		if ($lsdScenario) {
			$runs.Add((Invoke-EnvyRun 1 $exe $work $shipped @("`"$($lsd.torrents['private'].path)`"") { param($p) Invoke-LsdProbe $p }))
			Add-LsdCheck
		} else {
			$runs.Add((Invoke-EnvyRun 1 $exe $work $shipped))
		}
		$firstFiles = @(if (Test-Path -LiteralPath $dataDir) { Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name } | Sort-Object })
		$report.data_files = $firstFiles
		$savedCache = Test-SavedCache $cache
		Add-Check 'host cache saved by Envy' $(if ($savedCache) { 'PASS' } else { 'FAIL' }) 'expected a new, non-empty HostCache.dat after run 1'
		$smart = Get-EnvyValue 'Settings' 'SmartVersion'
		Add-Check 'settings saved by Envy' ($(if ($null -ne $smart) { 'PASS' } else { 'FAIL' })) "Settings\SmartVersion = $smart after run 1"
		Test-EnvyLog 1 $dataDir $runs[0]
		if ($Scenario -eq 'legacy-update-profile') {
			$update = Get-EnvyValue 'VersionCheck' 'UpdateCheck'
			Add-Check 'legacy update check turned off' ($(if ($update -eq 0) { 'PASS' } else { 'FAIL' })) "VersionCheck\UpdateCheck = $update after run 1 (seeded 1, expected 0)"
		}

		# Keep run 1 evidence outside Data so rotation cannot hide run 2 lines.
		foreach ($name in 'Envy.log', 'Envy.log.old') {
			$previousLog = Join-Path $dataDir $name
			if (Test-Path -LiteralPath $previousLog) {
				Move-Item -LiteralPath $previousLog -Destination ([IO.Path]::ChangeExtension($ReportPath, "run1.$name"))
			}
		}
		$runs.Add((Invoke-EnvyRun 2 $exe $work $shipped))
		Test-EnvyLog 2 $dataDir $runs[1]
		$auto = Get-EnvyValue 'Connection' 'AutoConnect'
		$secondFiles = @(if (Test-Path -LiteralPath $dataDir) { Get-ChildItem -LiteralPath $dataDir -File | ForEach-Object { $_.Name } })
		$lost = @($firstFiles | Where-Object { $_ -notin 'Envy.log', 'Envy.log.old' -and $secondFiles -notcontains $_ })
		$persisted = ($auto -eq 0) -and ($lost.Count -eq 0) -and $savedCache -and (Test-SavedCache $cache)
		Add-Check 'settings and data persist across restart' ($(if ($persisted) { 'PASS' } else { 'FAIL' })) "AutoConnect = $auto; $($firstFiles.Count) data file(s) from run 1, $($lost.Count) missing after run 2"
		$log = Join-Path $dataDir 'Envy.log'
		if (Test-Path -LiteralPath $log) { Copy-Item -LiteralPath $log -Destination ([IO.Path]::ChangeExtension($ReportPath, '.envy.log')) -Force }
		$completed = $true
	}
}
catch {
	Add-Check 'scenario execution' 'FAIL' $_.Exception.Message
}
finally {
	foreach ($process in $started) { Stop-SmokeProcess $process }
	foreach ($listener in $lsdListeners.Values) { $listener.Stop() }
	Remove-SmokeRules
	Restore-OutboundMonitoring
	if (-not $KeepProfile) {
		Remove-SmokeProfile
		if ($ownsWork) {
			try { Remove-Item -LiteralPath $work -Recurse -Force }
			catch { Add-Check 'working directory cleanup' 'FAIL' $_.Exception.Message }
		}
	}
	$failed = @($checks | Where-Object { $_.result -eq 'FAIL' })
	$closeChecks = @($checks | Where-Object { $_.name -like 'run * clean close' })
	$shutdownFailures = @($failed | Where-Object { $_.name -like 'run * clean close' -or
		$_.name -like 'run * clean-shutdown flag' -or $_.name -in @('forced termination', 'process cleanup') })
	$report.shutdown_result = if ($shutdownFailures.Count) { 'FAIL' } elseif ($closeChecks.Count -eq 2) { 'PASS' } else { 'NOT_RUN' }
	$report.result = Get-ScenarioResult $completed $report.shutdown_result
	$report.screenshots = $script:screenshots.ToArray()
	$report.human_live_test = 'NOT_PERFORMED'
	$report.advisory = $true
	$report.finished_utc = [DateTime]::UtcNow.ToString('o')
	$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding utf8
	if ($env:GITHUB_STEP_SUMMARY) {
		$rows = $checks | ForEach-Object { "| $($_.name) | $($_.result) | $($_.detail -replace '\|', '/') |" }
		$outboundRows = @($report.outbound.runs | ForEach-Object {
			"- run $($_.run): resolved $(if (@($_.dns).Count) { @($_.dns) -join ', ' } else { 'none' }); attempts $(if (@($_.connections).Count) { @($_.connections) -join ', ' } else { 'none' })" })
		$summary = @("### Startup smoke test ($Platform, $Scenario): $($report.result)", '', '| Check | Result | Detail |', '| --- | --- | --- |') + $rows +
			@('', 'Outbound activity of the tested process (DNS-Client log, Filtering Platform audit):') + $outboundRows +
			@('', "Discovery queries logged while loading the empty host cache: $(@($report.discovery_queries).Count) (listed in the JSON report).",
				$(if ($lsdScenario) { 'Run 1 also checks that a private torrent ignores LSD peers announced from the loopback (BEP 27/BEP 14); trackers, DHT and PEX are not covered.' } else { 'Startup, responsiveness, clean shutdown and persistence only; not a functional or network test.' }))
		[IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, ($summary -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
	}
}
if ($report.result -ne 'PASS') { exit 1 }
