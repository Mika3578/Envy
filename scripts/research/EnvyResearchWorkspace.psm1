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
	return (Resolve-Path -LiteralPath (Join-Path $here '..\..')).Path
}

function Resolve-UserPath {
	<#
	.SYNOPSIS
	  Expand ~ and resolve relative paths against PowerShell's current location.
	#>
	param([Parameter(Mandatory)][string]$Path)

	$expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim())
	if ($expanded.StartsWith('~')) {
		# Prefer process env so tests and dual-PC setups can override; GetFolderPath is last resort.
		$homePath = $env:HOME
		if (-not $homePath) { $homePath = $env:USERPROFILE }
		if (-not $homePath) { $homePath = [Environment]::GetFolderPath('UserProfile') }
		if (-not $homePath) { throw "Cannot expand '~' (home directory unknown): $Path" }
		if ($expanded -eq '~') {
			$expanded = $homePath
		} elseif ($expanded.StartsWith('~/') -or $expanded.StartsWith('~\')) {
			$expanded = Join-Path $homePath $expanded.Substring(2)
		}
	}
	if ([System.IO.Path]::IsPathRooted($expanded)) {
		return [System.IO.Path]::GetFullPath($expanded)
	}
	$base = (Get-Location -PSProvider FileSystem).ProviderPath
	return [System.IO.Path]::GetFullPath((Join-Path $base $expanded))
}

function Resolve-EnvyResearchRoot {
	param([string]$Override)

	if ($Override) {
		return Resolve-UserPath -Path $Override
	}
	if ($env:ENVY_RESEARCH_ROOT) {
		$fromEnv = $env:ENVY_RESEARCH_ROOT.Trim()
		if ($fromEnv) {
			return Resolve-UserPath -Path $fromEnv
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

function Invoke-GitQuiet {
	# Native git often writes progress to stderr. On PowerShell 7.0/7.1 with
	# $ErrorActionPreference Stop, merging stderr into the success stream can
	# terminate. Keep stderr out of the pipeline and inspect $LASTEXITCODE.
	param(
		[Parameter(Mandatory)][string[]]$GitArgs,
		[switch]$CaptureStdout
	)
	$prev = $ErrorActionPreference
	$ErrorActionPreference = 'Continue'
	try {
		if ($CaptureStdout) {
			$output = & git @GitArgs 2>$null
			$code = $LASTEXITCODE
			return [pscustomobject]@{ ExitCode = $code; Output = $output }
		}
		& git @GitArgs 1>$null 2>$null
		return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $null }
	} finally {
		$ErrorActionPreference = $prev
	}
}

function New-SourcesTemplateObject {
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
		sourcesError    = $null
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

function Test-IsUnfinishedNoCheckout {
	# `--no-checkout` / interrupted first pin: only `.git` is present. Retry must be allowed.
	$items = @(
		Get-ChildItem -LiteralPath . -Force -ErrorAction SilentlyContinue |
			Where-Object { $_.Name -ne '.git' }
	)
	return ($items.Count -eq 0)
}

function Assert-CleanCloneWorktree {
	param([string]$Dest)
	if (Test-IsUnfinishedNoCheckout) {
		return
	}
	$st = Invoke-GitQuiet -GitArgs @('status', '--porcelain') -CaptureStdout
	if ($st.ExitCode -ne 0) {
		throw "Unable to inspect worktree status for $Dest"
	}
	$lines = @(
		@($st.Output) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
	)
	if ($lines.Count -gt 0) {
		throw "Working tree has local changes; refusing to refresh $Dest (commit, stash, or discard first)"
	}
}

function Get-FetchHeadCommitSha {
	# Resolve FETCH_HEAD via git (works for `.git` dirs and gitfile/worktree layouts).
	# Read the file bytes; do not `checkout FETCH_HEAD` (name collision) or write tracking refs.
	$pathInfo = Invoke-GitQuiet -GitArgs @('rev-parse', '--git-path', 'FETCH_HEAD') -CaptureStdout
	if ($pathInfo.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace([string]$pathInfo.Output)) {
		return $null
	}
	$fetchHead = ([string]$pathInfo.Output).Trim()
	if (-not [System.IO.Path]::IsPathRooted($fetchHead)) {
		$fetchHead = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $fetchHead))
	}
	if (-not (Test-Path -LiteralPath $fetchHead)) {
		return $null
	}
	$line = Get-Content -LiteralPath $fetchHead -TotalCount 1 -ErrorAction SilentlyContinue
	if ([string]::IsNullOrWhiteSpace($line)) {
		return $null
	}
	$sha = ([string](($line -split '\s+', 2)[0])).Trim().ToLowerInvariant()
	if ($sha -notmatch '^[0-9a-f]{40}$') {
		return $null
	}
	return $sha
}

function Update-CloneToManifest {
	param(
		[string]$Dest,
		[string]$Url,
		[string]$RefName,
		[string]$Sha
	)

	$prev = Get-Location
	try {
		Set-Location -LiteralPath $Dest
		$setUrl = Invoke-GitQuiet -GitArgs @('remote', 'set-url', 'origin', $Url)
		if ($setUrl.ExitCode -ne 0) {
			$add = Invoke-GitQuiet -GitArgs @('remote', 'add', 'origin', $Url)
			if ($add.ExitCode -ne 0) {
				throw "Unable to set origin URL for $Dest"
			}
		}

		Assert-CleanCloneWorktree -Dest $Dest

		if ($Sha) {
			$have = Invoke-GitQuiet -GitArgs @('cat-file', '-e', "$Sha^{commit}")
			if ($have.ExitCode -ne 0) {
				$fetchSha = Invoke-GitQuiet -GitArgs @('fetch', '--depth', '1', 'origin', $Sha)
				if ($fetchSha.ExitCode -ne 0) {
					$unshallow = Invoke-GitQuiet -GitArgs @('fetch', '--unshallow', 'origin')
					if ($unshallow.ExitCode -ne 0) {
						$fetchAll = Invoke-GitQuiet -GitArgs @('fetch', 'origin')
						if ($fetchAll.ExitCode -ne 0) {
							throw "Unable to fetch sha $Sha for $Dest (remote may reject SHA wants)"
						}
					}
				}
			}
			$co = Invoke-GitQuiet -GitArgs @('checkout', '--detach', $Sha)
			if ($co.ExitCode -ne 0) {
				throw "Unable to checkout sha $Sha for $Dest"
			}
			return
		}

		if ($RefName -and $RefName -ne 'HEAD') {
			# Fetch the named tip only; check out the hex from FETCH_HEAD (no tracking-path write).
			$fetchRef = Invoke-GitQuiet -GitArgs @('fetch', '--depth', '1', 'origin', $RefName)
			if ($fetchRef.ExitCode -ne 0) {
				throw "git fetch of ref '$RefName' failed for $Dest"
			}
			$tip = Get-FetchHeadCommitSha
			if (-not $tip) {
				throw "Unable to read fetched tip for ref $RefName in $Dest"
			}
			$co = Invoke-GitQuiet -GitArgs @('checkout', '-B', $RefName, $tip)
			if ($co.ExitCode -ne 0) {
				# Linked worktrees (Git 2.44+) refuse -B when the branch is checked out elsewhere.
				$co2 = Invoke-GitQuiet -GitArgs @('checkout', '--detach', $tip)
				if ($co2.ExitCode -ne 0) {
					throw "Unable to update to ref $RefName for $Dest"
				}
			}
		} else {
			# Fetch current remote default; check out the hex tip (avoids symbolic origin/HEAD).
			$fetch = Invoke-GitQuiet -GitArgs @('fetch', '--depth', '1', 'origin', 'HEAD')
			if ($fetch.ExitCode -ne 0) {
				throw "git fetch of HEAD failed for $Dest"
			}
			$tip = Get-FetchHeadCommitSha
			if (-not $tip) {
				throw "Unable to read fetched HEAD tip for $Dest"
			}
			$co = Invoke-GitQuiet -GitArgs @('checkout', '--detach', $tip)
			if ($co.ExitCode -ne 0) {
				throw "Unable to update HEAD for $Dest"
			}
		}
	} finally {
		Set-Location -LiteralPath $prev.Path
	}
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
			$results.Add([pscustomobject]@{
					id     = $projId
					action = 'whatif'
					path   = $dest
					url    = $url
					head   = ''
				})
			continue
		}

		if (-not (Test-Path -LiteralPath (Join-Path $dest '.git'))) {
			if (Test-Path -LiteralPath $dest) {
				throw "Destination exists but is not a git clone: $dest"
			}
			$cloneArgs = @('clone')
			if ($sha) {
				# Prefer enough history for an arbitrary pin; blobless keeps size down.
				$cloneArgs += @('--filter=blob:none', '--no-checkout')
			} else {
				$cloneArgs += @('--depth', '1')
				if ($refName -and $refName -ne 'HEAD') {
					$cloneArgs += @('-b', $refName)
				}
				# Default-branch clone (no --no-single-branch); HEAD refresh fetches HEAD explicitly.
			}
			$cloneArgs += @('--', $url, $dest)
			$clone = Invoke-GitQuiet -GitArgs $cloneArgs
			if ($clone.ExitCode -ne 0) {
				throw "git clone failed for $projId (exit $($clone.ExitCode))"
			}
		}

		Update-CloneToManifest -Dest $dest -Url $url -RefName $refName -Sha $sha

		$headInfo = $null
		$prev = Get-Location
		try {
			Set-Location -LiteralPath $dest
			$headInfo = Invoke-GitQuiet -GitArgs @('rev-parse', 'HEAD') -CaptureStdout
		} finally {
			Set-Location -LiteralPath $prev.Path
		}
		if ($headInfo.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace([string]$headInfo.Output)) {
			throw "Unable to read HEAD for $projId"
		}
		$head = ([string]$headInfo.Output).Trim()
		$results.Add([pscustomobject]@{ id = $projId; action = 'acquired'; path = $dest; url = $url; head = $head })
	}
	return $results.ToArray()
}

function Write-ZipTree {
	param(
		[Parameter(Mandatory)][string]$SourceDir,
		[Parameter(Mandatory)][string]$ZipPath
	)
	# Compress-Archive skips hidden items (breaks .git). Use .NET ZipArchive with -Force enumeration.
	Add-Type -AssemblyName System.IO.Compression
	Add-Type -AssemblyName System.IO.Compression.FileSystem
	if (Test-Path -LiteralPath $ZipPath) {
		Remove-Item -LiteralPath $ZipPath -Force
	}
	$zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
	try {
		$sourceFull = [System.IO.Path]::GetFullPath($SourceDir).TrimEnd('\', '/')
		Get-ChildItem -LiteralPath $SourceDir -Force -Recurse | ForEach-Object {
			if ($_.PSIsContainer) { return }
			$full = $_.FullName
			$rel = $full.Substring($sourceFull.Length).TrimStart('\', '/')
			$rel = $rel -replace '\\', '/'
			[void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
				$zip,
				$full,
				$rel,
				[System.IO.Compression.CompressionLevel]::Optimal
			)
		}
	} finally {
		$zip.Dispose()
	}
}

# Import caps (private research archives). Fail closed on zip-slip / zip-bomb.
$script:MaxZipEntries = 20000
$script:MaxZipEntryUncompressedBytes = 256MB
$script:MaxZipTotalUncompressedBytes = 2GB

function Expand-ZipTree {
	param(
		[Parameter(Mandatory)][string]$ZipPath,
		[Parameter(Mandatory)][string]$DestinationDir
	)
	Add-Type -AssemblyName System.IO.Compression.FileSystem
	$destFull = [System.IO.Path]::GetFullPath($DestinationDir).TrimEnd('\', '/')
	if (-not (Test-Path -LiteralPath $destFull)) {
		New-Item -ItemType Directory -Path $destFull -Force | Out-Null
	}

	$zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
	try {
		if ($zip.Entries.Count -gt $script:MaxZipEntries) {
			throw ("Archive has too many entries ({0} > {1})" -f $zip.Entries.Count, $script:MaxZipEntries)
		}
		$totalUncompressed = [int64]0
		foreach ($entry in $zip.Entries) {
			$name = [string]$entry.FullName
			if ([string]::IsNullOrWhiteSpace($name)) { continue }
			# Normalize separators; reject absolute / drive-rooted / empty segments that escape.
			$norm = ($name -replace '\\', '/').TrimStart('/')
			if ($norm.Contains(':') -or $norm.StartsWith('//')) {
				throw "Refusing archive entry with absolute or UNC path: $name"
			}
			$parts = $norm -split '/'
			foreach ($part in $parts) {
				if ($part -eq '..') {
					throw "Refusing archive entry with path traversal: $name"
				}
			}
			$target = [System.IO.Path]::GetFullPath((Join-Path $destFull (($parts -join [System.IO.Path]::DirectorySeparatorChar))))
			Assert-PathInsideRoot -Root $destFull -Candidate $target

			if ($name.EndsWith('/') -or $name.EndsWith('\')) {
				if (-not (Test-Path -LiteralPath $target)) {
					New-Item -ItemType Directory -Path $target -Force | Out-Null
				}
				continue
			}

			if ($entry.Length -gt $script:MaxZipEntryUncompressedBytes) {
				throw ("Archive entry too large ({0} bytes): {1}" -f $entry.Length, $name)
			}
			$totalUncompressed += [int64]$entry.Length
			if ($totalUncompressed -gt $script:MaxZipTotalUncompressedBytes) {
				throw ("Archive uncompressed size exceeds limit ({0} bytes)" -f $script:MaxZipTotalUncompressedBytes)
			}

			$parent = Split-Path -Parent $target
			if ($parent -and -not (Test-Path -LiteralPath $parent)) {
				New-Item -ItemType Directory -Path $parent -Force | Out-Null
				Assert-PathInsideRoot -Root $destFull -Candidate $parent
			}
			[System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
			Assert-PathInsideRoot -Root $destFull -Candidate $target
		}
	} finally {
		$zip.Dispose()
	}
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

	$archiveFull = Resolve-UserPath -Path $ArchivePath
	$archiveDir = Split-Path -Parent $archiveFull
	if ($archiveDir -and -not (Test-Path -LiteralPath $archiveDir)) {
		New-Item -ItemType Directory -Path $archiveDir -Force | Out-Null
	}

	$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-research-export-" + [guid]::NewGuid().Guid)
	$tmpZip = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-research-export-" + [guid]::NewGuid().Guid + '.zip')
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
			$reposStage = Join-Path $stage 'repositories'
			New-Item -ItemType Directory -Path $reposStage -Force | Out-Null
			'# repositories (re-acquire via -Acquire after import)' |
				Set-Content -LiteralPath (Join-Path $reposStage 'README.md') -Encoding UTF8
		}

		Write-ZipTree -SourceDir $stage -ZipPath $tmpZip
		# Atomic replace: only remove the previous archive after a successful temp zip.
		if (Test-Path -LiteralPath $archiveFull) {
			Remove-Item -LiteralPath $archiveFull -Force
		}
		Move-Item -LiteralPath $tmpZip -Destination $archiveFull -Force
	} finally {
		Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
		if (Test-Path -LiteralPath $tmpZip) {
			Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
		}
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

	$archiveFull = Resolve-UserPath -Path $ArchivePath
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
		Expand-ZipTree -ZipPath $archiveFull -DestinationDir $stage
		Get-ChildItem -LiteralPath $stage -Force | ForEach-Object {
			$dest = Join-Path $root $_.Name
			Assert-PathInsideRoot -Root $root -Candidate $dest

			# Default export ships a repositories/ stub (README only). Never wipe
			# existing clones when the archive has no .git trees under repositories/.
			if ($_.Name -eq 'repositories' -and $_.PSIsContainer) {
				$stagedClones = @(
					Get-ChildItem -LiteralPath $_.FullName -Force -Directory -ErrorAction SilentlyContinue |
						Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName '.git') }
				)
				if ($stagedClones.Count -eq 0) {
					if (-not (Test-Path -LiteralPath $dest)) {
						New-Item -ItemType Directory -Path $dest -Force | Out-Null
					}
					Get-ChildItem -LiteralPath $_.FullName -Force | ForEach-Object {
						$childDest = Join-Path $dest $_.Name
						Assert-PathInsideRoot -Root $root -Candidate $childDest
						if ((-not $_.PSIsContainer) -or -not (Test-Path -LiteralPath $childDest)) {
							Copy-Item -LiteralPath $_.FullName -Destination $childDest -Recurse -Force
						}
					}
					return
				}
			}

			# Copy-Item -Recurse nests when $dest already exists as a directory
			# (handoffs -> handoffs/handoffs). Replace the top-level entry instead.
			if (Test-Path -LiteralPath $dest) {
				Remove-Item -LiteralPath $dest -Recurse -Force
			}
			Copy-Item -LiteralPath $_.FullName -Destination $dest -Recurse -Force
		}
	} finally {
		Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
	}
	return $root
}

Export-ModuleMember -Function @(
	'Get-EnvyRepoRoot',
	'Resolve-UserPath',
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
