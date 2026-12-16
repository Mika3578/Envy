# Shared helpers for the private Envy research workspace (.local/research).
# Tracked tooling only — never commit private research content.
Set-StrictMode -Version Latest

$script:ResearchSubdirs = @(
	'repositories',
	'development',
	'specifications',
	'analysis',
	'playbooks',
	'archives',
	'evidence',
	'handoffs',
	'tools'
)

$script:SeedFiles = @(
	'README.md',
	'AGENT_GUIDE.md',
	'PROGRESS.md',
	'SOURCES.json'
)

function Get-EnvyRepoRoot {
	$here = $PSScriptRoot
	# scripts/research -> repo root
	return (Resolve-Path (Join-Path $here '..\..')).Path
}

function Resolve-EnvyResearchRoot {
	<#
	.SYNOPSIS
	  Resolve the private research root (ENVY_RESEARCH_ROOT or <repo>/.local/research).
	#>
	param(
		[string]$Override
	)

	if ($Override) {
		return [System.IO.Path]::GetFullPath($Override)
	}
	if ($env:ENVY_RESEARCH_ROOT) {
		$fromEnv = $env:ENVY_RESEARCH_ROOT.Trim()
		if ($fromEnv) {
			return [System.IO.Path]::GetFullPath($fromEnv)
		}
	}
	$repo = Get-EnvyRepoRoot
	return [System.IO.Path]::GetFullPath((Join-Path $repo '.local\research'))
}

function Assert-SafeResearchId {
	param([string]$Id)
	if ([string]::IsNullOrWhiteSpace($Id)) {
		throw 'Repository id is required.'
	}
	if ($Id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
		throw "Invalid repository id '$Id' (allowed: letters, digits, '.', '_', '-')."
	}
}

function Assert-PathInsideRoot {
	param(
		[string]$Root,
		[string]$Candidate
	)
	$rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
	$candFull = [System.IO.Path]::GetFullPath($Candidate)
	$prefix = $rootFull + [System.IO.Path]::DirectorySeparatorChar
	if ($candFull -ne $rootFull -and -not $candFull.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
		throw "Refusing path outside research root: $Candidate"
	}
}

function New-SourcesTemplateObject {
	# Empty template — no client list. Operators fill SOURCES.json privately.
	return [ordered]@{
		schemaVersion = 1
		notes         = 'Private research manifest. Populate repositories locally; do not commit this file.'
		repositories  = @()
	}
}

function ConvertTo-SourcesJson {
	param($Object)
	return ($Object | ConvertTo-Json -Depth 8)
}

function Read-SourcesManifest {
	param([string]$Path)
	if (-not (Test-Path -LiteralPath $Path)) {
		throw "SOURCES.json not found: $Path"
	}
	$raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
	if ([string]::IsNullOrWhiteSpace($raw)) {
		throw "SOURCES.json is empty: $Path"
	}
	$doc = $raw | ConvertFrom-Json
	$schemaProp = $doc.PSObject.Properties['schemaVersion']
	if ($null -eq $schemaProp -or [int]$schemaProp.Value -lt 1) {
		throw "SOURCES.json missing schemaVersion >= 1: $Path"
	}
	$reposProp = $doc.PSObject.Properties['repositories']
	if ($null -eq $reposProp) {
		throw "SOURCES.json missing repositories array: $Path"
	}
	return $doc
}

function Get-SourcesRepositoryEntries {
	param($Manifest)
	$repos = @($Manifest.repositories)
	$result = @()
	foreach ($item in $repos) {
		if ($null -eq $item) { continue }
		$idProp = $item.PSObject.Properties['id']
		$urlProp = $item.PSObject.Properties['url']
		if ($null -eq $idProp -or [string]::IsNullOrWhiteSpace([string]$idProp.Value)) {
			throw 'SOURCES.json entry missing id.'
		}
		if ($null -eq $urlProp -or [string]::IsNullOrWhiteSpace([string]$urlProp.Value)) {
			throw "SOURCES.json entry '$($idProp.Value)' missing url."
		}
		Assert-SafeResearchId -Id ([string]$idProp.Value)
		$result += $item
	}
	return $result
}

function Initialize-EnvyResearchWorkspace {
	param(
		[string]$ResearchRoot,
		[switch]$Force
	)

	$root = Resolve-EnvyResearchRoot -Override $ResearchRoot
	if (-not (Test-Path -LiteralPath $root)) {
		New-Item -ItemType Directory -Path $root -Force | Out-Null
	}

	foreach ($name in $script:ResearchSubdirs) {
		$dir = Join-Path $root $name
		if (-not (Test-Path -LiteralPath $dir)) {
			New-Item -ItemType Directory -Path $dir -Force | Out-Null
		}
		$marker = Join-Path $dir 'README.md'
		if (-not (Test-Path -LiteralPath $marker)) {
			@(
				"# $name",
				'',
				'Private research material. Do not commit this directory into Envy.',
				''
			) -join "`n" | Set-Content -LiteralPath $marker -Encoding UTF8
		}
	}

	$readme = Join-Path $root 'README.md'
	if (-not (Test-Path -LiteralPath $readme) -or $Force) {
		@(
			'# Private Envy research workspace',
			'',
			'This tree is gitignored (`.local/`) or lives under `ENVY_RESEARCH_ROOT`.',
			'Tracked helpers: `scripts/research/research-workspace.ps1`.',
			'',
			'Do not paste private notes into tracked Envy files or CI.',
			''
		) -join "`n" | Set-Content -LiteralPath $readme -Encoding UTF8
	}

	$guide = Join-Path $root 'AGENT_GUIDE.md'
	if (-not (Test-Path -LiteralPath $guide) -or $Force) {
		@(
			'# Agent guide (private)',
			'',
			'Discovery only. Never require this tree in CI. Never commit it.',
			''
		) -join "`n" | Set-Content -LiteralPath $guide -Encoding UTF8
	}

	$progress = Join-Path $root 'PROGRESS.md'
	if (-not (Test-Path -LiteralPath $progress) -or $Force) {
		@(
			'# Progress (private)',
			'',
			'- Workspace initialized.',
			''
		) -join "`n" | Set-Content -LiteralPath $progress -Encoding UTF8
	}

	$sources = Join-Path $root 'SOURCES.json'
	if (-not (Test-Path -LiteralPath $sources) -or $Force) {
		ConvertTo-SourcesJson (New-SourcesTemplateObject) |
			Set-Content -LiteralPath $sources -Encoding UTF8
	}

	return $root
}

function Get-EnvyResearchWorkspaceStatus {
	param([string]$ResearchRoot)

	$root = Resolve-EnvyResearchRoot -Override $ResearchRoot
	$status = [ordered]@{
		root            = $root
		exists          = (Test-Path -LiteralPath $root)
		envOverride     = [bool]$env:ENVY_RESEARCH_ROOT
		sourcesPresent  = $false
		repositoryCount = 0
		clonedCount     = 0
		missingDirs     = @()
		seedMissing     = @()
	}

	if (-not $status.exists) {
		return $status
	}

	foreach ($name in $script:ResearchSubdirs) {
		if (-not (Test-Path -LiteralPath (Join-Path $root $name))) {
			$status.missingDirs += $name
		}
	}
	foreach ($name in $script:SeedFiles) {
		if (-not (Test-Path -LiteralPath (Join-Path $root $name))) {
			$status.seedMissing += $name
		}
	}

	$sourcesPath = Join-Path $root 'SOURCES.json'
	if (Test-Path -LiteralPath $sourcesPath) {
		$status.sourcesPresent = $true
		try {
			$manifest = Read-SourcesManifest -Path $sourcesPath
			$entries = @(Get-SourcesRepositoryEntries -Manifest $manifest)
			$status.repositoryCount = $entries.Count
			$reposRoot = Join-Path $root 'repositories'
			foreach ($entry in $entries) {
				$dir = Join-Path $reposRoot ([string]$entry.id)
				if (Test-Path -LiteralPath (Join-Path $dir '.git')) {
					$status.clonedCount++
				}
			}
		} catch {
			$status.sourcesError = $_.Exception.Message
		}
	}

	return $status
}

function Invoke-ResearchAcquire {
	param(
		[string]$ResearchRoot,
		[string]$Id,
		[switch]$All,
		[switch]$WhatIf
	)

	$root = Resolve-EnvyResearchRoot -Override $ResearchRoot
	if (-not (Test-Path -LiteralPath $root)) {
		throw "Research root missing. Run -Setup first: $root"
	}
	$sourcesPath = Join-Path $root 'SOURCES.json'
	$manifest = Read-SourcesManifest -Path $sourcesPath
	$entries = @(Get-SourcesRepositoryEntries -Manifest $manifest)
	if ($entries.Count -eq 0) {
		throw 'SOURCES.json has no repositories. Add private entries locally (do not hard-code clients in tracked scripts).'
	}

	$selected = @()
	if ($Id) {
		Assert-SafeResearchId -Id $Id
		$selected = @($entries | Where-Object { [string]$_.id -eq $Id })
		if ($selected.Count -eq 0) {
			throw "Unknown repository id '$Id' in SOURCES.json."
		}
	} elseif ($All) {
		$selected = $entries
	} else {
		$selected = @(
			$entries | Where-Object {
				$prop = $_.PSObject.Properties['acquireDefault']
				($null -ne $prop) -and ($prop.Value -eq $true)
			}
		)
		if ($selected.Count -eq 0) {
			throw 'No acquireDefault entries. Pass -All or -Id <id>.'
		}
	}

	$reposRoot = Join-Path $root 'repositories'
	if (-not (Test-Path -LiteralPath $reposRoot)) {
		New-Item -ItemType Directory -Path $reposRoot -Force | Out-Null
	}

	$results = [System.Collections.Generic.List[object]]::new()
	foreach ($entry in $selected) {
		$projId = [string]$entry.id
		$url = [string]$entry.url
		$dest = Join-Path $reposRoot $projId
		Assert-PathInsideRoot -Root $reposRoot -Candidate $dest

		$refProp = $entry.PSObject.Properties['ref']
		$shaProp = $entry.PSObject.Properties['sha']
		$refName = if ($null -ne $refProp -and $refProp.Value) { [string]$refProp.Value } else { 'HEAD' }
		$sha = if ($null -ne $shaProp -and $shaProp.Value) { [string]$shaProp.Value } else { '' }

		if ($WhatIf) {
			$results.Add([pscustomobject]@{ id = $projId; action = 'whatif'; path = $dest; url = $url })
			continue
		}

		if (-not (Test-Path -LiteralPath (Join-Path $dest '.git'))) {
			if (Test-Path -LiteralPath $dest) {
				throw "Destination exists but is not a git clone: $dest"
			}
			# Prefer an explicit branch so bare remotes without HEAD still check out.
			$cloneArgs = @('clone', '--depth', '1')
			if ($refName -and $refName -ne 'HEAD') {
				$cloneArgs += @('-b', $refName)
			} else {
				$cloneArgs += '--no-single-branch'
			}
			$cloneArgs += @('--', $url, $dest)
			& git @cloneArgs 2>&1 | Out-Null
			if ($LASTEXITCODE -ne 0) {
				throw "git clone failed for $projId (exit $LASTEXITCODE)"
			}
		} else {
			Push-Location $dest
			try {
				& git fetch --depth 1 origin $refName 2>&1 | Out-Null
				if ($LASTEXITCODE -ne 0) {
					& git fetch --depth 1 origin 2>&1 | Out-Null
					if ($LASTEXITCODE -ne 0) {
						throw "git fetch failed for $projId"
					}
				}
			} finally {
				Pop-Location
			}
		}

		if ($sha) {
			Push-Location $dest
			try {
				& git checkout --detach $sha 2>&1 | Out-Null
				if ($LASTEXITCODE -ne 0) {
					& git fetch --depth 1 origin $sha 2>&1 | Out-Null
					if ($LASTEXITCODE -ne 0) { throw "Unable to fetch sha $sha for $projId" }
					& git checkout --detach $sha 2>&1 | Out-Null
					if ($LASTEXITCODE -ne 0) { throw "Unable to checkout sha $sha for $projId" }
				}
			} finally {
				Pop-Location
			}
		} elseif ($refName -and $refName -ne 'HEAD') {
			Push-Location $dest
			try {
				& git checkout $refName 2>&1 | Out-Null
				if ($LASTEXITCODE -ne 0) {
					& git checkout -B $refName "origin/$refName" 2>&1 | Out-Null
					if ($LASTEXITCODE -ne 0) {
						throw "Unable to checkout ref $refName for $projId"
					}
				}
			} finally {
				Pop-Location
			}
		}

		$head = ''
		Push-Location $dest
		try {
			$head = ((& git rev-parse HEAD 2>&1) | Out-String).Trim()
			if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($head)) {
				throw "Unable to read HEAD for $projId"
			}
		} finally {
			Pop-Location
		}
		$results.Add([pscustomobject]@{ id = $projId; action = 'acquired'; path = $dest; head = $head })
	}
	# Native git stdout is discarded above so the pipeline stays clean.
	# Callers should wrap with @() so a single row still has Count 1.
	return $results.ToArray()
}

function Export-EnvyResearchWorkspace {
	param(
		[string]$ResearchRoot,
		[Parameter(Mandatory)]
		[string]$ArchivePath,
		[switch]$IncludeRepositories
	)

	$root = Resolve-EnvyResearchRoot -Override $ResearchRoot
	if (-not (Test-Path -LiteralPath $root)) {
		throw "Research root missing: $root"
	}

	$archiveFull = [System.IO.Path]::GetFullPath($ArchivePath)
	$archiveDir = Split-Path -Parent $archiveFull
	if ($archiveDir -and -not (Test-Path -LiteralPath $archiveDir)) {
		New-Item -ItemType Directory -Path $archiveDir -Force | Out-Null
	}

	$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-research-export-" + [guid]::NewGuid().Guid)
	New-Item -ItemType Directory -Path $stage -Force | Out-Null
	try {
		$include = @(
			'README.md', 'AGENT_GUIDE.md', 'PROGRESS.md', 'SOURCES.json',
			'BEST_OF.md', 'ENVY_GAPS.md', 'LICENSE_MATRIX.md', 'PRIORITIES.md'
		)
		foreach ($name in $include) {
			$src = Join-Path $root $name
			if (Test-Path -LiteralPath $src) {
				Copy-Item -LiteralPath $src -Destination (Join-Path $stage $name) -Force
			}
		}
		foreach ($name in @('development', 'specifications', 'analysis', 'playbooks', 'archives', 'evidence', 'handoffs', 'tools')) {
			$src = Join-Path $root $name
			if (Test-Path -LiteralPath $src) {
				Copy-Item -LiteralPath $src -Destination (Join-Path $stage $name) -Recurse -Force
			}
		}
		if ($IncludeRepositories) {
			$src = Join-Path $root 'repositories'
			if (Test-Path -LiteralPath $src) {
				Copy-Item -LiteralPath $src -Destination (Join-Path $stage 'repositories') -Recurse -Force
			}
		} else {
			# Keep empty marker so import recreates the slot.
			$reposStage = Join-Path $stage 'repositories'
			New-Item -ItemType Directory -Path $reposStage -Force | Out-Null
			'# repositories (re-acquire via -Acquire after import)' |
				Set-Content -LiteralPath (Join-Path $reposStage 'README.md') -Encoding UTF8
		}

		if (Test-Path -LiteralPath $archiveFull) {
			Remove-Item -LiteralPath $archiveFull -Force
		}
		Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archiveFull -Force
	} finally {
		Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
	}
	return $archiveFull
}

function Import-EnvyResearchWorkspace {
	param(
		[Parameter(Mandatory)]
		[string]$ArchivePath,
		[string]$ResearchRoot,
		[switch]$Force
	)

	$archiveFull = [System.IO.Path]::GetFullPath($ArchivePath)
	if (-not (Test-Path -LiteralPath $archiveFull)) {
		throw "Archive not found: $archiveFull"
	}

	$root = Resolve-EnvyResearchRoot -Override $ResearchRoot
	if ((Test-Path -LiteralPath $root) -and -not $Force) {
		$existing = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue)
		if ($existing.Count -gt 0) {
			throw "Research root is not empty. Pass -Force to merge/overwrite: $root"
		}
	}
	if (-not (Test-Path -LiteralPath $root)) {
		New-Item -ItemType Directory -Path $root -Force | Out-Null
	}

	$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-research-import-" + [guid]::NewGuid().Guid)
	New-Item -ItemType Directory -Path $stage -Force | Out-Null
	try {
		Expand-Archive -LiteralPath $archiveFull -DestinationPath $stage -Force
		Get-ChildItem -LiteralPath $stage -Force | ForEach-Object {
			$dest = Join-Path $root $_.Name
			Assert-PathInsideRoot -Root $root -Candidate $dest
			if ($_.PSIsContainer) {
				if (Test-Path -LiteralPath $dest) {
					Copy-Item -LiteralPath $_.FullName -Destination $root -Recurse -Force
				} else {
					Copy-Item -LiteralPath $_.FullName -Destination $dest -Recurse -Force
				}
			} else {
				Copy-Item -LiteralPath $_.FullName -Destination $dest -Force
			}
		}
	} finally {
		Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
	}
	return $root
}

Export-ModuleMember -Function @(
	'Get-EnvyRepoRoot',
	'Resolve-EnvyResearchRoot',
	'Initialize-EnvyResearchWorkspace',
	'Get-EnvyResearchWorkspaceStatus',
	'Invoke-ResearchAcquire',
	'Export-EnvyResearchWorkspace',
	'Import-EnvyResearchWorkspace',
	'Read-SourcesManifest',
	'Get-SourcesRepositoryEntries',
	'New-SourcesTemplateObject',
	'ConvertTo-SourcesJson',
	'Assert-SafeResearchId'
)
