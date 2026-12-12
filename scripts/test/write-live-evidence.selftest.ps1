#Requires -Version 7.2
# SPDX-License-Identifier: AGPL-3.0-or-later
# The fixture binary is data only. No desktop or profile access is needed.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) "envy-manifest-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $root | Out-Null
try {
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
	Write-Host 'PASS: missing, partial and four mismatched evidence cases'
} finally {
	Remove-Item -LiteralPath $root -Recurse -Force
}
