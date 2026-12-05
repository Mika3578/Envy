#!/usr/bin/env pwsh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Self-test: version tooling must bind the pre-release label as data, never
# re-parse it as PowerShell or workflow script source.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path $PSScriptRoot -Parent
$autoVersion = Join-Path $PSScriptRoot 'auto-version.ps1'

$parameter = (Get-Command $autoVersion).Parameters['PreReleaseLabel']
$pattern = $parameter.Attributes |
	Where-Object { $_ -is [System.Management.Automation.ValidatePatternAttribute] }
if ($null -eq $pattern) {
	throw 'auto-version.ps1 -PreReleaseLabel lost its ValidatePattern attribute'
}

foreach ($label in @('dev', 'beta.1', 'rc-2', 'preview.0.x', 'Alpha')) {
	if (-not [regex]::IsMatch($label, $pattern.RegexPattern, $pattern.Options)) {
		throw "Valid pre-release label rejected: '$label'"
	}
}

$rejected = @('', 'dev;calc', "dev'", 'dev"', '$(Get-Date)', 'a b', "dev`n", 'a..b', '.a', 'a.', 'dev+meta')
foreach ($label in $rejected) {
	if ([regex]::IsMatch($label, $pattern.RegexPattern, $pattern.Options)) {
		throw "Unsafe pre-release label accepted: '$label'"
	}
}

# Parameter binding must enforce the attribute before any script code runs.
$bindingFailed = $false
try {
	& $autoVersion -PreRelease -PreReleaseLabel 'x;Write-Output pwned' | Out-Null
} catch [System.Management.Automation.ParameterBindingException] {
	$bindingFailed = $true
}
if (-not $bindingFailed) {
	throw 'auto-version.ps1 accepted an unsafe -PreReleaseLabel at binding time'
}

$sinks = @(
	(Join-Path $PSScriptRoot 'bump-version.ps1'),
	(Join-Path $root '.github/workflows/version-management.yml')
)
foreach ($file in $sinks) {
	$hits = Select-String -Path $file -Pattern '\bInvoke-Expression\b|(^|[\s;|(])iex\s' -CaseSensitive:$false
	if ($hits) {
		throw "Invoke-Expression reintroduced in ${file}: $($hits[0].Line.Trim())"
	}
}

# Workflow inputs may only be mapped into env: entries, not expanded in scripts.
$workflow = Join-Path $root '.github/workflows/version-management.yml'
foreach ($hit in Select-String -Path $workflow -Pattern '\$\{\{\s*inputs\.') {
	if ($hit.Line -notmatch '^\s+[A-Z][A-Z0-9_]*:\s*\$\{\{\s*inputs\.[a-z_]+\s*\}\}\s*$') {
		throw "Workflow input expanded outside env: at line $($hit.LineNumber): $($hit.Line.Trim())"
	}
}

Write-Host 'version-label self-test: OK'
