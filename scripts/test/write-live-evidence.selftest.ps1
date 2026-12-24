#Requires -Version 7.2
# SPDX-License-Identifier: AGPL-3.0-or-later
# The fixture binary is data only. No desktop or profile access is needed.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) "envy-manifest-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $root | Out-Null
try {
	$oldRunner = $env:RUNNER_ENVIRONMENT
	try {
		$env:RUNNER_ENVIRONMENT = 'self-hosted'
		& (Join-Path $PSScriptRoot 'save-failed-window.ps1') -ProcessId 1 -BinaryPath 'fixture' -ReportDir $root -Label 'refusal'
		throw 'Unexpected local capture.'
	} catch {
		if ($_.Exception.Message -notlike 'Window capture requires*') { throw }
	} finally {
		$env:RUNNER_ENVIRONMENT = $oldRunner
	}
	$writer = Join-Path $PSScriptRoot 'write-live-evidence.ps1'
	$binary = Join-Path $root 'fixture.bin'
	$report = Join-Path $root 'startup-smoke.json'
	$output = Join-Path $root 'manifest.json'
	Set-Content -LiteralPath $binary -Value 'fixture'
	$params = @{
		OutputPath = $output; BinaryPath = $binary; ReportDir = $root
		HeadSha = 'a' * 40; BuiltSha = 'a' * 40; Architecture = 'x64'
	}
	& $writer @params
	$manifest = Get-Content $output -Raw | ConvertFrom-Json
	if ($manifest.shutdown_result -ne 'NOT_RUN') { throw 'Missing reports must stay untested.' }

	$pass = @{
		result = 'PASS'; shutdown_result = 'PASS'; platform = 'x64'
		runtime_sha256 = (Get-FileHash $binary -Algorithm SHA256).Hash
	}
	$pass | ConvertTo-Json | Set-Content $report
	& $writer @params
	$manifest = Get-Content $output -Raw | ConvertFrom-Json
	if ($manifest.gui_scenarios.'startup-smoke.json'.result -ne 'PASS' -or
		$manifest.shutdown_result -ne 'PARTIAL') { throw 'Single valid scenario was not preserved.' }

	foreach ($field in 'shutdown_result', 'platform', 'runtime_sha256', 'BuiltSha') {
		$test = $pass.Clone()
		$inputParams = $params.Clone()
		if ($field -eq 'BuiltSha') { $inputParams.BuiltSha = 'b' * 40 }
		else { $test[$field] = 'mismatch' }
		$test | ConvertTo-Json | Set-Content $report
		$rejected = $false
		try { & $writer @inputParams }
		catch {
			if ($_.Exception.Message -notlike 'Passing smoke evidence*') { throw }
			$rejected = $true
		}
		if (-not $rejected) { throw "Accepted an invalid $field." }
	}
	$test = $pass.Clone()
	$test.screenshots = @('../startup-smoke-invalid.png')
	$test | ConvertTo-Json | Set-Content $report
	try {
		& $writer @params
		throw 'Accepted a screenshot outside the report directory.'
	} catch {
		if ($_.Exception.Message -notlike 'Expected an existing screenshot*') { throw }
	}
	$pass | ConvertTo-Json | Set-Content $report
	$inputParams = $params.Clone()
	$inputParams.HeadSha = $inputParams.BuiltSha = 'abbreviated'
	try {
		& $writer @inputParams
		throw 'Accepted a shortened commit identifier.'
	} catch {
		if ($_.Exception.Message -notlike 'Passing smoke evidence*') { throw }
	}
	Write-Host 'PASS: missing, partial, mismatched and unsafe evidence'
} finally {
	$expectedParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/')
	if ((Split-Path -Parent $root) -ne $expectedParent -or (Split-Path -Leaf $root) -notmatch '^envy-manifest-[0-9a-f]{32}$') {
		throw 'Unexpected fixture directory.'
	}
	Remove-Item -LiteralPath $root -Recurse -Force
}
