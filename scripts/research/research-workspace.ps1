#!/usr/bin/env pwsh
#Requires -Version 7.0
<#
.SYNOPSIS
  Manage the private Envy research workspace (.local/research or ENVY_RESEARCH_ROOT).

.DESCRIPTION
  Tracked helper for setup / status / acquire / export / import of the gitignored
  research tree. Repository lists come only from a private SOURCES.json — this
  script does not hard-code client names. Never commits private research.

.EXAMPLE
  ./scripts/research/research-workspace.ps1 -Setup
.EXAMPLE
  ./scripts/research/research-workspace.ps1 -Status
.EXAMPLE
  ./scripts/research/research-workspace.ps1 -Acquire -All
.EXAMPLE
  ./scripts/research/research-workspace.ps1 -Export -ArchivePath "$HOME/envy-research.zip"
.EXAMPLE
  ./scripts/research/research-workspace.ps1 -Import -ArchivePath "$HOME/envy-research.zip" -Force
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
	[Parameter(ParameterSetName = 'Setup')]
	[switch]$Setup,

	[Parameter(ParameterSetName = 'Status')]
	[switch]$Status,

	[Parameter(ParameterSetName = 'Acquire')]
	[switch]$Acquire,

	[Parameter(ParameterSetName = 'Export')]
	[switch]$Export,

	[Parameter(ParameterSetName = 'Import')]
	[switch]$Import,

	[string]$ResearchRoot = '',

	[Parameter(ParameterSetName = 'Acquire')]
	[string]$Id = '',

	[Parameter(ParameterSetName = 'Acquire')]
	[switch]$All,

	[Parameter(ParameterSetName = 'Acquire')]
	[switch]$WhatIf,

	[Parameter(ParameterSetName = 'Export', Mandatory)]
	[Parameter(ParameterSetName = 'Import', Mandatory)]
	[string]$ArchivePath = '',

	[Parameter(ParameterSetName = 'Export')]
	[switch]$IncludeRepositories,

	[Parameter(ParameterSetName = 'Setup')]
	[Parameter(ParameterSetName = 'Import')]
	[switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$modulePath = Join-Path $PSScriptRoot 'EnvyResearchWorkspace.psm1'
Import-Module $modulePath -Force

# Default to Status when no action switch is set (DefaultParameterSetName).
if (-not ($Setup -or $Status -or $Acquire -or $Export -or $Import)) {
	$Status = $true
}

if ($Setup) {
	$root = Initialize-EnvyResearchWorkspace -ResearchRoot $ResearchRoot -Force:$Force
	Write-Host "Research workspace ready: $root" -ForegroundColor Green
	exit 0
}

if ($Status) {
	$st = Get-EnvyResearchWorkspaceStatus -ResearchRoot $ResearchRoot
	Write-Host '== Envy research workspace status ==' -ForegroundColor Cyan
	Write-Host ("Root:              {0}" -f $st.root)
	Write-Host ("Exists:            {0}" -f $st.exists)
	Write-Host ("ENVY_RESEARCH_ROOT:{0}" -f $st.envOverride)
	if (-not $st.exists) {
		Write-Host 'Run -Setup to create the skeleton.' -ForegroundColor DarkYellow
		exit 0
	}
	Write-Host ("SOURCES.json:      {0}" -f $st.sourcesPresent)
	Write-Host ("Manifest entries:  {0}" -f $st.repositoryCount)
	Write-Host ("Cloned locally:    {0}" -f $st.clonedCount)
	if ($st.missingDirs.Count) {
		Write-Host ("Missing dirs:      {0}" -f ($st.missingDirs -join ', ')) -ForegroundColor DarkYellow
	}
	if ($st.seedMissing.Count) {
		Write-Host ("Missing seed:      {0}" -f ($st.seedMissing -join ', ')) -ForegroundColor DarkYellow
	}
	# Status is an ordered dictionary; read keys directly (not PSObject.Properties).
	if ($st.Contains('sourcesError') -and $st.sourcesError) {
		Write-Host ("SOURCES error:     {0}" -f $st.sourcesError) -ForegroundColor Red
		exit 1
	}
	exit 0
}

if ($Acquire) {
	$rows = @(Invoke-ResearchAcquire -ResearchRoot $ResearchRoot -Id $Id -All:$All -WhatIf:$WhatIf)
	foreach ($row in $rows) {
		$detail = $row.path
		if ($row.PSObject.Properties['head'] -and $row.head) {
			$detail = $row.head
		}
		Write-Host ("{0,-24} {1,-10} {2}" -f $row.id, $row.action, $detail)
	}
	exit 0
}

if ($Export) {
	$path = Export-EnvyResearchWorkspace -ResearchRoot $ResearchRoot -ArchivePath $ArchivePath -IncludeRepositories:$IncludeRepositories
	Write-Host "Exported: $path" -ForegroundColor Green
	exit 0
}

if ($Import) {
	$root = Import-EnvyResearchWorkspace -ArchivePath $ArchivePath -ResearchRoot $ResearchRoot -Force:$Force
	Write-Host "Imported into: $root" -ForegroundColor Green
	Write-Host 'Re-run -Acquire if clones were omitted from the archive.' -ForegroundColor DarkGray
	exit 0
}

throw 'No action selected.'
