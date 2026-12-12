#Requires -Version 7.2
# SPDX-License-Identifier: AGPL-3.0-or-later
# Exercise the evidence checks without launching Envy or changing Windows settings.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$engine = Join-Path $PSScriptRoot 'startup-smoke.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($engine, [ref]$null, [ref]$errors)
if ($errors) { throw ($errors -join [Environment]::NewLine) }
foreach ($fn in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
	# Only load function bodies. The engine's entry point requires a disposable runner.
	. ([scriptblock]::Create($fn.Extent.Text))
}

function Assert-Equal($Actual, $Expected, $Case) {
	if ($Actual -ne $Expected) { throw "$Case expected $Expected, got $Actual" }
	Write-Host "ok $Case"
}

$checks = [Collections.Generic.List[object]]::new()
$lsdScenario = $false
$lsdCheck = 'private torrent ignores LSD peers'
Add-Check 'test profile seeded' 'PASS' ''
Assert-Equal (Get-ScenarioResult $false 'NOT_RUN') 'FAIL' 'setup alone'
Assert-Equal (Get-ScenarioResult $false 'PASS') 'FAIL' 'exception after clean shutdown'
Assert-Equal (Get-ScenarioResult $true 'NOT_RUN') 'FAIL' 'missing shutdown'
Assert-Equal (Get-ScenarioResult $true 'PASS') 'PASS' 'completed scenario'
$lsdScenario = $true
Assert-Equal (Get-ScenarioResult $true 'PASS') 'NOT_RUN' 'missing LSD control'
$LsdSeconds = 1
$clock = [Diagnostics.Stopwatch]::new()
Assert-Equal (Get-LsdTimeout $clock 3000) 1000 'socket timeout limited by scenario'
Assert-Equal (Get-LsdTimeout $clock 200) 200 'shorter poll timeout retained'

$dnsLog = 'fixture'
$wfpSubcategory = 'fixture'
$monitor = @{ dns = $false; wfp = $false; dns_was_enabled = $true; wfp_previous = $null }
function wevtutil {
	if ($args[0] -eq 'gl') { $script:LASTEXITCODE = 1; return }
	$script:changed = $true
	$script:LASTEXITCODE = 3
}
function auditpol { $script:LASTEXITCODE = 3 }
$changed = $false
Enable-OutboundMonitoring
Assert-Equal $changed $false 'unknown DNS state left alone'
$monitor.dns = $true
$monitor.dns_was_enabled = $false
$monitor.wfp = $true
$monitor.wfp_previous = 'No Auditing'
function Get-SmokeEvents { throw 'fixture read error' }
$null = Get-RunOutbound @{ pid = 123; started = Get-Date }
Assert-Equal $readable.dns $false 'unavailable DNS evidence'
Assert-Equal $readable.wfp $false 'unavailable audit evidence'
Restore-OutboundMonitoring
Assert-Equal @($checks | Where-Object name -like 'restore *').Count 2 'both restore failures reported after read errors'
Assert-Equal (Get-ScenarioResult $true 'PASS') 'FAIL' 'cleanup error vetoes success'

& {
	$createdRules = @(@{ Name = 'outbound-only' })
	$script:removed = ''
	function Remove-SmokeFirewallRule { param($Name) $script:removed = $Name }
	Remove-SmokeRules
	Assert-Equal $script:removed 'outbound-only' 'partial firewall setup'
}

$dir = Join-Path ([IO.Path]::GetTempPath()) "envy-evidence-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $dir | Out-Null
try {
	$regRoot = Join-Path $dir 'fixture'
	New-Item -ItemType Directory -Path $regRoot | Out-Null
	$tag = 'ours'
	function Get-SmokeProfileOwner { return 'other' }
	$ownsProfile = $false
	Remove-SmokeProfile
	$ownsProfile = $true
	Remove-SmokeProfile
	Assert-Equal (Test-Path -LiteralPath $regRoot) $true 'unowned profiles left intact'

	$cache = Join-Path $dir 'HostCache.dat'
	Assert-Equal (Test-SavedCache $cache) $false 'missing host cache'
	[IO.File]::WriteAllText($cache, '')
	Assert-Equal (Test-SavedCache $cache) $false 'empty host cache'
	[IO.File]::WriteAllText($cache, 'fixture')
	Assert-Equal (Test-SavedCache $cache) $true 'saved host cache'

	$discoveryPattern = 'Querying discovery service'
	$forbiddenPattern = 'Update: '
	$forbiddenLabel = 'offline'
	$urlHostPattern = '://(?<host>[a-z]+)'
	$ForbiddenHostPattern = 'legacy\.example'
	$ruleAdded = $true
	$report = @{ discovery_queries = @(); outbound = @{ runs = @() } }
	$readable = @{ dns = $true; wfp = $true }
	function Get-RunOutbound { return @{ dns = @($query); connections = @() } }
	$log = Join-Path $dir 'Envy.log'
	Set-Content -LiteralPath $log -Value 'startup'
	$query = [Net.Dns]::GetHostName()
	$checks.Clear()
	Test-EnvyLog 1 $dir @{}
	Assert-Equal $checks[-1].result 'PASS' 'unqualified runner name'
	Set-Content -LiteralPath "$log.old" -Value 'Querying discovery service'
	$query = 'unrelated-test-name'
	Test-EnvyLog 2 $dir @{}
	Assert-Equal $checks[-1].result 'FAIL' 'other single-label name'
	Assert-Equal $report.discovery_queries.Count 1 'rotated log scanned'

	$dest = Join-Path $dir 'preflight.json'
	& pwsh -NoProfile -File $engine -PortableDir (Join-Path $dir 'absent') -Platform x64 -ReportPath $dest
	Assert-Equal $LASTEXITCODE 1 'preflight exit'
	Assert-Equal (Get-Content -LiteralPath $dest -Raw | ConvertFrom-Json).result 'FAIL' 'preflight report'
	$zero = Join-Path $dir 'zero.json'
	& pwsh -NoProfile -File $engine -PortableDir (Join-Path $dir 'absent') -Platform x64 -ReportPath $zero -RunSeconds 0 2>$null
	Assert-Equal $LASTEXITCODE 1 'zero responsiveness duration rejected'
	Assert-Equal (Test-Path -LiteralPath $zero) $false 'invalid parameters rejected before preflight'
} finally {
	Remove-Item -LiteralPath $dir -Recurse -Force
}
