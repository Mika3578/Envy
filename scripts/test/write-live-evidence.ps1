#Requires -Version 5.1
<#
.SYNOPSIS
  Write a machine-readable advisory evidence manifest for one isolated GUI observation.

.DESCRIPTION
  Collects identity, build, test, and GUI scenario results already produced by
  the startup smoke engine. The manifest records automated observations.
  The maintainer performs the separate human live test.
  Unknown future fields may be added by later readers; this writer keeps
  schema_version 1 and the fields consumed by advisory SHA records.
#>
param(
	[Parameter(Mandatory)] [string] $OutputPath,
	[string] $PrNumber = '',
	[string] $HeadSha = '',
	[string] $BaseSha = '',
	[string] $BuiltSha = '',
	[string] $Configuration = 'Release',
	[string] $Architecture = '',
	[string] $RunnerOs = '',
	[string] $CompilerVersion = '',
	[string] $BinaryPath = '',
	[string] $WorkflowRunId = '',
	[string] $EnvyTests = 'NOT_RUN',
	[string] $ReportDir = '',
	[string] $EnvironmentLimits = 'Automated observation only. Record the actual runner limitations separately.'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-SmokeResult([string] $Path) {
	if (-not (Test-Path -LiteralPath $Path)) {
		return [ordered]@{ result = 'NOT_RUN'; shutdown_result = 'NOT_RUN'; report = [IO.Path]::GetFileName($Path) }
	}
	$doc = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
	if ($doc.result -eq 'PASS' -and ($HeadSha -notmatch '^[a-fA-F0-9]{40}\z' -or
		$Architecture -notin 'x64', 'Win32' -or -not $binaryHash -or $doc.runtime_sha256 -ne $binaryHash -or
		$doc.platform -ne $Architecture -or $doc.shutdown_result -ne 'PASS' -or
		-not $HeadSha -or $HeadSha -ne $BuiltSha)) {
		throw 'Passing smoke evidence does not match the observed build or clean shutdown.'
	}
	$shutdown = 'NOT_RUN'
	if ($doc.PSObject.Properties.Name -contains 'shutdown_result' -and $doc.shutdown_result) {
		$shutdown = [string]$doc.shutdown_result
	}
	$shots = @()
	if ($doc.PSObject.Properties.Name -contains 'screenshots') { $shots = @($doc.screenshots) }
	foreach ($shot in $shots) {
		if ($shot -isnot [string] -or $shot -notmatch '^startup-smoke[-a-z0-9_.]*\.png\z' -or
			-not (Test-Path -LiteralPath (Join-Path $ReportDir $shot) -PathType Leaf)) {
			throw 'Expected an existing screenshot basename from this report directory.'
		}
	}
	return [ordered]@{
		result = [string]$doc.result
		shutdown_result = $shutdown
		report = [IO.Path]::GetFileName($Path)
		screenshots = $shots
		scenario = $(if ($doc.PSObject.Properties.Name -contains 'scenario') { [string]$doc.scenario } else { '' })
	}
}

$binaryHash = ''
if ($BinaryPath -and (Test-Path -LiteralPath $BinaryPath)) {
	$binaryHash = (Get-FileHash -LiteralPath $BinaryPath -Algorithm SHA256).Hash
}

$scenarios = [ordered]@{}
$logs = @()
$screenshots = @()
$shutdown = 'NOT_RUN'
if ($ReportDir -and (Test-Path -LiteralPath $ReportDir)) {
	foreach ($name in @('startup-smoke.json', 'startup-smoke-legacy-update.json', 'startup-smoke-private-lsd.json')) {
		$scenarios[$name] = Read-SmokeResult (Join-Path $ReportDir $name)
	}
	$logs = @(Get-ChildItem -LiteralPath $ReportDir -Filter 'startup-smoke*' -File |
		Where-Object { $_.Name -match '\.log(\.old)?$' } | ForEach-Object { $_.Name })
	$screenshots = @(Get-ChildItem -LiteralPath $ReportDir -Filter 'startup-smoke*.png' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
	$shutdownValues = @($scenarios.Values | ForEach-Object { $_.shutdown_result })
	if ($shutdownValues -contains 'FAIL') { $shutdown = 'FAIL' }
	elseif ($shutdownValues.Count -gt 0 -and @($shutdownValues | Where-Object { $_ -ne 'PASS' }).Count -eq 0) { $shutdown = 'PASS' }
	elseif ($shutdownValues -contains 'PASS') { $shutdown = 'PARTIAL' }
}

if (-not $RunnerOs) {
	$RunnerOs = [string]$env:RUNNER_OS
	if (-not $RunnerOs) { $RunnerOs = [System.Environment]::OSVersion.VersionString }
}

$manifest = [ordered]@{
	schema_version = 1
	kind = 'envy-live-test-evidence'
	advisory = $true
	quality_gate = $false
	attestation = $false
	human_live_test = 'NOT_PERFORMED'
	pr_number = $PrNumber
	head_sha = $HeadSha
	expected_sha = $HeadSha
	base_sha = $BaseSha
	built_sha = $BuiltSha
	configuration = $Configuration
	architecture = $Architecture
	runner_os = $RunnerOs
	compiler_version = $CompilerVersion
	binary_sha256 = $binaryHash
	workflow_run_id = $WorkflowRunId
	envytests = $EnvyTests
	gui_scenarios = $scenarios
	logs = $logs
	screenshots = $screenshots
	screenshot_is_proof = $false
	shutdown_result = $shutdown
	environment_limits = $EnvironmentLimits
}

$parent = Split-Path -Parent $OutputPath
if ($parent -and -not (Test-Path -LiteralPath $parent)) {
	New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding utf8
Write-Host 'Wrote advisory evidence manifest.'
