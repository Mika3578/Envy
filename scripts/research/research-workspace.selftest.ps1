#!/usr/bin/env pwsh
#Requires -Version 7.0
# Synthetic coverage for research-workspace helpers (no hard-coded clients, no network).
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$modulePath = Join-Path $PSScriptRoot 'EnvyResearchWorkspace.psm1'
Import-Module $modulePath -Force

function Assert-True {
	param([bool]$Condition, [string]$Message)
	if (-not $Condition) { throw $Message }
}

function Assert-Throws {
	param([scriptblock]$Block, [string]$Pattern = '')
	$threw = $false
	try { & $Block } catch {
		$threw = $true
		if ($Pattern -and $_.Exception.Message -notmatch $Pattern) {
			throw "Throw message mismatch. Expected /$Pattern/ got: $($_.Exception.Message)"
		}
	}
	if (-not $threw) { throw 'Expected script block to throw' }
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("envy-research-selftest-" + [guid]::NewGuid().Guid)
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
	# --- Resolve root: override and ENVY_RESEARCH_ROOT ---
	$resolved = Resolve-EnvyResearchRoot -Override (Join-Path $tmp 'override-root')
	Assert-True ($resolved -eq [System.IO.Path]::GetFullPath((Join-Path $tmp 'override-root'))) 'Override root mismatch'

	$envPrev = $env:ENVY_RESEARCH_ROOT
	try {
		$env:ENVY_RESEARCH_ROOT = Join-Path $tmp 'env-root'
		$fromEnv = Resolve-EnvyResearchRoot
		Assert-True ($fromEnv -eq [System.IO.Path]::GetFullPath((Join-Path $tmp 'env-root'))) 'ENVY_RESEARCH_ROOT mismatch'
	} finally {
		if ($null -eq $envPrev) { Remove-Item Env:ENVY_RESEARCH_ROOT -ErrorAction SilentlyContinue }
		else { $env:ENVY_RESEARCH_ROOT = $envPrev }
	}

	# --- Setup skeleton ---
	$research = Join-Path $tmp 'research'
	$root = Initialize-EnvyResearchWorkspace -ResearchRoot $research
	Assert-True (Test-Path -LiteralPath (Join-Path $root 'SOURCES.json')) 'SOURCES.json missing after setup'
	Assert-True (Test-Path -LiteralPath (Join-Path $root 'repositories')) 'repositories/ missing after setup'

	$template = Get-Content -LiteralPath (Join-Path $root 'SOURCES.json') -Raw
	Assert-True ($template -match '"repositories"\s*:\s*\[\s*\]') 'Template must ship an empty repositories array'
	Assert-True ($template -notmatch 'emule|amule|gnutella|bittorrent') 'Tracked template must not hard-code clients'

	$st = Get-EnvyResearchWorkspaceStatus -ResearchRoot $research
	Assert-True ($st.exists -eq $true) 'Status should report exists'
	Assert-True ($st.sourcesPresent -eq $true) 'SOURCES should be present'
	Assert-True ($st.repositoryCount -eq 0) 'Empty template has zero entries'

	# --- Synthetic local "remotes" (no network) ---
	$remoteA = Join-Path $tmp 'remote-a.git'
	$remoteB = Join-Path $tmp 'remote-b.git'
	New-Item -ItemType Directory -Path $remoteA -Force | Out-Null
	New-Item -ItemType Directory -Path $remoteB -Force | Out-Null
	Push-Location $remoteA
	try {
		& git init --bare | Out-Null
	} finally { Pop-Location }
	Push-Location $remoteB
	try {
		& git init --bare | Out-Null
	} finally { Pop-Location }

	$workA = Join-Path $tmp 'seed-a'
	New-Item -ItemType Directory -Path $workA -Force | Out-Null
	Push-Location $workA
	try {
		& git init | Out-Null
		& git config user.email 'selftest@users.noreply.github.com'
		& git config user.name 'selftest'
		'alpha' | Set-Content -LiteralPath (Join-Path $workA 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'seed a' | Out-Null
		& git branch -M main | Out-Null
		& git remote add origin $remoteA
		& git push -u origin main | Out-Null
	} finally { Pop-Location }

	$workB = Join-Path $tmp 'seed-b'
	New-Item -ItemType Directory -Path $workB -Force | Out-Null
	Push-Location $workB
	try {
		& git init | Out-Null
		& git config user.email 'selftest@users.noreply.github.com'
		& git config user.name 'selftest'
		'beta' | Set-Content -LiteralPath (Join-Path $workB 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'seed b' | Out-Null
		& git branch -M main | Out-Null
		& git remote add origin $remoteB
		& git push -u origin main | Out-Null
		$shaB = (& git rev-parse HEAD).Trim()
	} finally { Pop-Location }

	# Explicit file:// URLs (path-only Uri AbsoluteUri can be null on some hosts)
	$urlA = 'file://' + ($remoteA -replace '\\', '/')
	$urlB = 'file://' + ($remoteB -replace '\\', '/')
	if ($urlA -notmatch '^file:///') {
		# Windows drive paths become file:///C:/...
		$urlA = 'file:///' + ($remoteA -replace '\\', '/')
		$urlB = 'file:///' + ($remoteB -replace '\\', '/')
	}

	$manifest = [ordered]@{
		schemaVersion = 1
		notes         = 'synthetic selftest only'
		repositories  = @(
			[ordered]@{ id = 'synth-a'; url = $urlA; ref = 'main'; acquireDefault = $true },
			[ordered]@{ id = 'synth-b'; url = $urlB; ref = 'main'; sha = $shaB; acquireDefault = $false }
		)
	}
	ConvertTo-SourcesJson $manifest | Set-Content -LiteralPath (Join-Path $root 'SOURCES.json') -Encoding UTF8

	# Default acquire = acquireDefault only
	$rows = @(Invoke-ResearchAcquire -ResearchRoot $research)
	Assert-True (@($rows).Count -eq 1) ("Default acquire should select one acquireDefault entry (got {0})" -f (@($rows).Count))
	Assert-True ($rows[0].id -eq 'synth-a') 'Expected synth-a'
	Assert-True (Test-Path -LiteralPath (Join-Path $root 'repositories' 'synth-a' '.git')) 'synth-a clone missing'

	$rowsAll = @(Invoke-ResearchAcquire -ResearchRoot $research -All)
	Assert-True (@($rowsAll).Count -eq 2) ("-All should acquire both (got {0})" -f (@($rowsAll).Count))
	Assert-True (Test-Path -LiteralPath (Join-Path $root 'repositories' 'synth-b' '.git')) 'synth-b clone missing'

	Push-Location (Join-Path $root 'repositories' 'synth-b')
	try {
		$headB = ((& git rev-parse HEAD) | Out-String).Trim()
	} finally { Pop-Location }
	Assert-True ($headB -eq $shaB) 'synth-b should be pinned to sha'

	Assert-Throws { Assert-SafeResearchId -Id '../evil' } -Pattern 'Invalid repository id'
	Assert-Throws { Invoke-ResearchAcquire -ResearchRoot $research -Id 'missing-id' } -Pattern 'Unknown repository id'

	# --- Export / import round-trip (metadata; no repository trees) ---
	$archive = Join-Path $tmp 'pack.zip'
	'note' | Set-Content -LiteralPath (Join-Path $root 'handoffs' 'note.md') -Encoding UTF8
	$exported = Export-EnvyResearchWorkspace -ResearchRoot $research -ArchivePath $archive
	Assert-True (Test-Path -LiteralPath $exported) 'Export archive missing'

	$importRoot = Join-Path $tmp 'imported'
	$imported = Import-EnvyResearchWorkspace -ArchivePath $archive -ResearchRoot $importRoot
	Assert-True (Test-Path -LiteralPath (Join-Path $imported 'SOURCES.json')) 'Import lost SOURCES.json'
	Assert-True (Test-Path -LiteralPath (Join-Path $imported 'handoffs' 'note.md')) 'Import lost handoff note'
	Assert-True (-not (Test-Path -LiteralPath (Join-Path $imported 'repositories' 'synth-a' '.git'))) 'Default export must omit clones'

	# -Import -Force must replace existing dirs (not nest handoffs/handoffs)
	$forceRoot = Join-Path $tmp 'import-force'
	New-Item -ItemType Directory -Path (Join-Path $forceRoot 'handoffs') -Force | Out-Null
	'stale' | Set-Content -LiteralPath (Join-Path $forceRoot 'handoffs' 'old.md') -Encoding UTF8
	$null = Import-EnvyResearchWorkspace -ArchivePath $archive -ResearchRoot $forceRoot -Force
	Assert-True (Test-Path -LiteralPath (Join-Path $forceRoot 'handoffs' 'note.md')) 'Force import must place handoffs/note.md'
	Assert-True (-not (Test-Path -LiteralPath (Join-Path $forceRoot 'handoffs' 'handoffs'))) 'Force import must not nest handoffs/handoffs'
	Assert-True (-not (Test-Path -LiteralPath (Join-Path $forceRoot 'handoffs' 'old.md'))) 'Force import must replace existing handoffs/'

	# Default export stub must not wipe existing clones on -Import -Force
	$keepClones = Join-Path $tmp 'keep-clones'
	Copy-Item -LiteralPath $research -Destination $keepClones -Recurse -Force
	Assert-True (Test-Path -LiteralPath (Join-Path $keepClones 'repositories' 'synth-a' '.git')) 'precondition: clone present'
	$null = Import-EnvyResearchWorkspace -ArchivePath $archive -ResearchRoot $keepClones -Force
	Assert-True (Test-Path -LiteralPath (Join-Path $keepClones 'repositories' 'synth-a' '.git')) 'Force import of stub must preserve clones'
	Assert-True (Test-Path -LiteralPath (Join-Path $keepClones 'handoffs' 'note.md')) 'Force import still updates handoffs'

	# Entry script smoke (Status)
	$script = Join-Path $PSScriptRoot 'research-workspace.ps1'
	& $script -Status -ResearchRoot $research
	if ($LASTEXITCODE -ne 0) { throw "research-workspace.ps1 -Status failed: $LASTEXITCODE" }

	# Broken SOURCES.json must fail Status (ordered-dict sourcesError path)
	'{ not-json' | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8
	& $script -Status -ResearchRoot $research
	if ($LASTEXITCODE -eq 0) { throw 'Status must exit non-zero for invalid SOURCES.json' }
	ConvertTo-SourcesJson $manifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8

	# WhatIf must not throw under StrictMode (always emits head='')
	$what = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-a' -WhatIf)
	Assert-True (@($what).Count -eq 1) 'WhatIf should return one row'
	Assert-True ($null -ne $what[0].PSObject.Properties['head']) 'WhatIf row must include head'

	# Refresh must move an existing clone to a newer tip
	Push-Location $workA
	try {
		'alpha2' | Set-Content -LiteralPath (Join-Path $workA 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'seed a2' | Out-Null
		& git push origin main | Out-Null
		$shaA2 = ((& git rev-parse HEAD) | Out-String).Trim()
	} finally { Pop-Location }
	$rowsRefresh = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-a')
	Assert-True ($rowsRefresh[0].head -eq $shaA2) 'Existing clone must refresh to latest tip'

	# Dirty worktree must refuse refresh (no silent discard)
	$cloneA = Join-Path $research 'repositories' 'synth-a'
	'dirty' | Set-Content -LiteralPath (Join-Path $cloneA 'README.md') -Encoding UTF8
	Assert-Throws { Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-a' } -Pattern 'local changes'
	# Restore clean tree for later steps
	Push-Location $cloneA
	try {
		& git checkout -- README.md | Out-Null
	} finally { Pop-Location }

	# Failed named-ref fetch must not silently succeed via default-branch fallback
	$badManifest = [ordered]@{
		schemaVersion = 1
		notes         = 'synthetic selftest only'
		repositories  = @(
			[ordered]@{ id = 'synth-a'; url = $urlA; ref = 'no-such-branch'; acquireDefault = $true }
		)
	}
	ConvertTo-SourcesJson $badManifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8
	Assert-Throws { Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-a' } -Pattern "ref 'no-such-branch'"
	ConvertTo-SourcesJson $manifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8

	# HEAD / omitted ref must follow remote default (origin/HEAD), not an arbitrary FETCH_HEAD tip
	$remoteHead = Join-Path $tmp 'remote-head.git'
	$workHead = Join-Path $tmp 'seed-head'
	New-Item -ItemType Directory -Path $remoteHead -Force | Out-Null
	Push-Location $remoteHead
	try { & git init --bare | Out-Null } finally { Pop-Location }
	New-Item -ItemType Directory -Path $workHead -Force | Out-Null
	Push-Location $workHead
	try {
		& git init | Out-Null
		& git config user.email 'selftest@users.noreply.github.com'
		& git config user.name 'selftest'
		'default' | Set-Content -LiteralPath (Join-Path $workHead 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'default tip' | Out-Null
		& git branch -M main | Out-Null
		& git checkout -b other | Out-Null
		'other' | Set-Content -LiteralPath (Join-Path $workHead 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'other tip' | Out-Null
		& git remote add origin $remoteHead
		& git push -u origin main | Out-Null
		& git push -u origin other | Out-Null
		& git symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/main | Out-Null
		# Bare repos need HEAD -> main
		Push-Location $remoteHead
		try { & git symbolic-ref HEAD refs/heads/main | Out-Null } finally { Pop-Location }
		$shaDefault = ((& git rev-parse main) | Out-String).Trim()
	} finally { Pop-Location }
	$urlHead = 'file://' + ($remoteHead -replace '\\', '/')
	if ($urlHead -notmatch '^file:///') {
		$urlHead = 'file:///' + ($remoteHead -replace '\\', '/')
	}
	$headManifest = [ordered]@{
		schemaVersion = 1
		notes         = 'synthetic selftest only'
		repositories  = @(
			[ordered]@{ id = 'synth-head'; url = $urlHead; acquireDefault = $true }
		)
	}
	ConvertTo-SourcesJson $headManifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8
	$rowsHead = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-head')
	Assert-True ($rowsHead[0].head -eq $shaDefault) 'HEAD acquire must follow remote default branch'

	# After remote default switches, HEAD refresh must follow the new tip
	Push-Location $remoteHead
	try { & git symbolic-ref HEAD refs/heads/other | Out-Null } finally { Pop-Location }
	Push-Location $workHead
	try { $shaOther = ((& git rev-parse other) | Out-String).Trim() } finally { Pop-Location }
	$rowsHead2 = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-head')
	Assert-True ($rowsHead2[0].head -eq $shaOther) 'HEAD refresh must follow changed remote default'

	# Interrupted --no-checkout SHA clone must be retryable
	$remoteRetry = Join-Path $tmp 'remote-retry.git'
	$workRetry = Join-Path $tmp 'seed-retry'
	New-Item -ItemType Directory -Path $remoteRetry -Force | Out-Null
	Push-Location $remoteRetry
	try { & git init --bare | Out-Null } finally { Pop-Location }
	New-Item -ItemType Directory -Path $workRetry -Force | Out-Null
	Push-Location $workRetry
	try {
		& git init | Out-Null
		& git config user.email 'selftest@users.noreply.github.com'
		& git config user.name 'selftest'
		'retry' | Set-Content -LiteralPath (Join-Path $workRetry 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'retry seed' | Out-Null
		& git branch -M main | Out-Null
		& git remote add origin $remoteRetry
		& git push -u origin main | Out-Null
		$shaRetry = ((& git rev-parse HEAD) | Out-String).Trim()
	} finally { Pop-Location }
	$urlRetry = 'file://' + ($remoteRetry -replace '\\', '/')
	if ($urlRetry -notmatch '^file:///') {
		$urlRetry = 'file:///' + ($remoteRetry -replace '\\', '/')
	}
	$retryDest = Join-Path $research 'repositories' 'synth-retry'
	& git clone --filter=blob:none --no-checkout -- $urlRetry $retryDest 1>$null 2>$null
	Assert-True (Test-Path -LiteralPath (Join-Path $retryDest '.git')) 'precondition: unfinished no-checkout clone'
	$retryManifest = [ordered]@{
		schemaVersion = 1
		notes         = 'synthetic selftest only'
		repositories  = @(
			[ordered]@{ id = 'synth-retry'; url = $urlRetry; ref = 'main'; sha = $shaRetry; acquireDefault = $false }
		)
	}
	ConvertTo-SourcesJson $retryManifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8
	$rowsRetry = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-retry')
	Assert-True ($rowsRetry[0].head -eq $shaRetry) 'Interrupted no-checkout SHA clone must finish on retry'

	# Leftover nested tracking path must not block a later sibling/parent ref fetch
	Push-Location $workA
	try {
		& git checkout -b feature | Out-Null
		'feature' | Set-Content -LiteralPath (Join-Path $workA 'README.md') -Encoding UTF8
		& git add README.md | Out-Null
		& git commit -m 'feature tip' | Out-Null
		& git push -u origin feature | Out-Null
		$shaFeature = ((& git rev-parse HEAD) | Out-String).Trim()
		& git checkout main | Out-Null
	} finally { Pop-Location }
	$trackingNest = Join-Path $research 'repositories' 'synth-a' '.git' 'refs' 'remotes' 'origin' 'feature'
	New-Item -ItemType Directory -Path $trackingNest -Force | Out-Null
	('0' * 40) | Set-Content -LiteralPath (Join-Path $trackingNest 'foo') -Encoding ascii -NoNewline
	$featureManifest = [ordered]@{
		schemaVersion = 1
		notes         = 'synthetic selftest only'
		repositories  = @(
			[ordered]@{ id = 'synth-a'; url = $urlA; ref = 'feature'; acquireDefault = $true }
		)
	}
	ConvertTo-SourcesJson $featureManifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8
	$rowsFeature = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-a')
	Assert-True ($rowsFeature[0].head -eq $shaFeature) 'Named ref must ignore leftover nested tracking path'

	# Linked worktree (.git file): primary keeps `main` checked out so `checkout -B main`
	# fails on Git 2.44+; refresh must fall back to detached tip (and still resolve FETCH_HEAD).
	$wtMain = Join-Path $tmp 'wt-main'
	& git clone -b main -- $urlA $wtMain 1>$null 2>$null
	if ($LASTEXITCODE -ne 0) { throw "worktree base clone failed: $LASTEXITCODE" }
	$wtPath = [System.IO.Path]::GetFullPath((Join-Path $research 'repositories' 'synth-wt'))
	if (Test-Path -LiteralPath $wtPath) { Remove-Item -LiteralPath $wtPath -Recurse -Force }
	$wtAdd = & git -C $wtMain worktree add --detach $wtPath 2>&1
	if ($LASTEXITCODE -ne 0) { throw "worktree add failed: $LASTEXITCODE ($wtAdd)" }
	$gitFile = Join-Path $wtPath '.git'
	Assert-True ((Test-Path -LiteralPath $gitFile) -and -not (Test-Path -LiteralPath $gitFile -PathType Container)) 'precondition: gitfile worktree'
	$wtManifest = [ordered]@{
		schemaVersion = 1
		notes         = 'synthetic selftest only'
		repositories  = @(
			[ordered]@{ id = 'synth-wt'; url = $urlA; ref = 'main'; acquireDefault = $false }
		)
	}
	ConvertTo-SourcesJson $wtManifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8
	$rowsWt = @(Invoke-ResearchAcquire -ResearchRoot $research -Id 'synth-wt')
	Assert-True ($null -ne $rowsWt[0].head -and $rowsWt[0].head.Length -eq 40) 'Linked worktree refresh must detach when branch is locked'

	ConvertTo-SourcesJson $manifest | Set-Content -LiteralPath (Join-Path $research 'SOURCES.json') -Encoding UTF8

	# ~ expansion for archive paths (HOME / USERPROFILE override)
	$fakeHome = Join-Path $tmp 'fake-home'
	New-Item -ItemType Directory -Path $fakeHome -Force | Out-Null
	$prevHome = $env:HOME
	$prevUserProfile = $env:USERPROFILE
	try {
		$env:HOME = $fakeHome
		$env:USERPROFILE = $fakeHome
		$expanded = Resolve-UserPath -Path '~/pack.zip'
		$expectedPrefix = [System.IO.Path]::GetFullPath($fakeHome)
		Assert-True ($expanded.StartsWith($expectedPrefix)) '~ must expand to HOME/USERPROFILE override'
	} finally {
		if ($null -eq $prevHome) { Remove-Item Env:HOME -ErrorAction SilentlyContinue } else { $env:HOME = $prevHome }
		if ($null -eq $prevUserProfile) { Remove-Item Env:USERPROFILE -ErrorAction SilentlyContinue } else { $env:USERPROFILE = $prevUserProfile }
	}

	# IncludeRepositories must preserve .git (hidden) metadata
	$archiveWithRepos = Join-Path $tmp 'with-repos.zip'
	$null = Export-EnvyResearchWorkspace -ResearchRoot $research -ArchivePath $archiveWithRepos -IncludeRepositories
	$importRepos = Join-Path $tmp 'imported-repos'
	$null = Import-EnvyResearchWorkspace -ArchivePath $archiveWithRepos -ResearchRoot $importRepos
	Assert-True (Test-Path -LiteralPath (Join-Path $importRepos 'repositories' 'synth-a' '.git')) 'Export with repos must keep .git'

	# Zip-slip via -Import: traversal entries must fail closed (no write outside root).
	Add-Type -AssemblyName System.IO.Compression
	Add-Type -AssemblyName System.IO.Compression.FileSystem
	$slipZip = Join-Path $tmp 'zip-slip.zip'
	$slipRoot = Join-Path $tmp 'zip-slip-root'
	$outsideProbe = Join-Path $tmp 'zip-slip-outside.txt'
	if (Test-Path -LiteralPath $outsideProbe) { Remove-Item -LiteralPath $outsideProbe -Force }
	$zs = [System.IO.Compression.ZipFile]::Open($slipZip, [System.IO.Compression.ZipArchiveMode]::Create)
	try {
		$entry = $zs.CreateEntry('../zip-slip-outside.txt')
		$writer = New-Object System.IO.StreamWriter($entry.Open())
		try { $writer.Write('pwn') } finally { $writer.Dispose() }
	} finally {
		$zs.Dispose()
	}
	$slipFailed = $false
	try {
		$null = Import-EnvyResearchWorkspace -ArchivePath $slipZip -ResearchRoot $slipRoot -Force
	} catch {
		$slipFailed = $true
	}
	Assert-True $slipFailed 'Zip-slip import must throw'
	Assert-True (-not (Test-Path -LiteralPath $outsideProbe)) 'Zip-slip must not write outside research root'

	Write-Host 'research-workspace selftest: passed' -ForegroundColor Green
} finally {
	Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
