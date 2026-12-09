#Requires -Version 7.2
<#
.SYNOPSIS
  Checks the gzip resource CustomBuild of Envy.vcxproj (#478) after a normal
  build: regeneration, an incremental rebuild, and a compressor launch
  failure that must fail the build and keep the tracked .gz files.

.DESCRIPTION
  Runs MSBuild target CustomBuild on Envy\Envy.vcxproj only, so it takes
  seconds after a full build. Byte identity is checked with git against the
  committed About.htm.gz and Browser.htm.gz. The failure case hides
  Envy\Res\gzip.exe, the cause in #478 (cmd.exe truncated the redirect target
  before the missing program failed). The script restores gzip.exe and the
  tracked files, removes staging leftovers, and checks that the next build
  recovers. Each check prints PASS or FAIL; the script exits 1 on any FAIL.

.EXAMPLE
  pwsh scripts/test/gzip-resources-check.ps1 -Platform x64 -PlatformToolset v145
#>
param(
	[Parameter(Mandatory)] [ValidateSet('x64', 'Win32')] [string] $Platform,
	[string] $Configuration = 'Release',
	[string] $PlatformToolset = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$res = Join-Path $repo 'Envy\Res'
$project = Join-Path $repo 'Envy\Envy.vcxproj'
$gzip = Join-Path $res 'gzip.exe'
$hidden = "$gzip.hidden-by-gzip-resources-check"
$sources = @('About.htm', 'Browser.htm')
$tracked = @($sources | ForEach-Object { "Envy/Res/$_.gz" })
$results = [System.Collections.Generic.List[object]]::new()

function Add-Result([string] $Name, [bool] $Ok, [string] $Detail) {
	$verdict = if ($Ok) { 'PASS' } else { 'FAIL' }
	$results.Add([pscustomobject]@{ name = $Name; result = $verdict; detail = $Detail })
	Write-Host ("{0,-5} {1}: {2}" -f $verdict, $Name, $Detail)
}

function Invoke-CustomBuild([string] $Label) {
	$msbuildArgs = @($project, '/t:CustomBuild', '/nologo', '/verbosity:minimal',
		"/p:Configuration=$Configuration", "/p:Platform=$Platform",
		"/p:SolutionDir=$repo\Visual Studio\", '/p:WindowsTargetPlatformVersion=10.0')
	if ($PlatformToolset) { $msbuildArgs += "/p:PlatformToolset=$PlatformToolset" }
	& msbuild @msbuildArgs 2>&1 | ForEach-Object { Write-Host "  [$Label] $_" }
	return $LASTEXITCODE
}

# True when both tracked .gz files match the committed bytes.
function Test-TrackedIdentical {
	& git -C $repo diff --quiet -- @tracked
	return $LASTEXITCODE -eq 0
}

function Get-Leftovers {
	return @(Get-ChildItem -LiteralPath $res -Filter '*.gz.*.tmp' -File | ForEach-Object { $_.Name })
}

function Update-Sources {
	foreach ($s in $sources) { (Get-Item -LiteralPath (Join-Path $res $s)).LastWriteTimeUtc = [DateTime]::UtcNow }
}

if (-not (Test-Path -LiteralPath $gzip)) { throw "Missing $gzip" }

try {
	Add-Result 'full build kept the tracked .gz files' (Test-TrackedIdentical) 'git diff against the committed About.htm.gz and Browser.htm.gz'

	# Regeneration: newer sources force the CustomBuild step to run again.
	Update-Sources
	$code = Invoke-CustomBuild 'regenerate'
	$left = @(Get-Leftovers)
	Add-Result 'regeneration succeeds' ($code -eq 0) "MSBuild exit code $code"
	Add-Result 'regenerated .gz files are byte-identical' (Test-TrackedIdentical) 'deterministic gzip -n output'
	Add-Result 'no staging file left after success' ($left.Count -eq 0) $(if ($left.Count) { $left -join ', ' } else { 'none' })

	# Incremental: nothing changed, so the build must succeed without touching the outputs.
	$before = @($sources | ForEach-Object { (Get-Item -LiteralPath (Join-Path $res "$_.gz")).LastWriteTimeUtc })
	$code = Invoke-CustomBuild 'incremental'
	$after = @($sources | ForEach-Object { (Get-Item -LiteralPath (Join-Path $res "$_.gz")).LastWriteTimeUtc })
	$rewritten = @(0..($sources.Count - 1) | Where-Object { $before[$_] -ne $after[$_] }).Count
	Add-Result 'incremental build succeeds' ($code -eq 0) "MSBuild exit code $code; $rewritten of $($sources.Count) .gz file(s) rewritten"
	Add-Result 'incremental build keeps the bytes' (Test-TrackedIdentical) 'git diff against the committed files'

	# Failure: the compressor cannot start. The build must fail and keep the tracked files.
	Update-Sources
	Move-Item -LiteralPath $gzip -Destination $hidden
	$code = Invoke-CustomBuild 'gzip missing'
	Add-Result 'missing compressor fails the build' ($code -ne 0) "MSBuild exit code $code"
	Add-Result 'missing compressor keeps the tracked .gz files' (Test-TrackedIdentical) 'git diff against the committed files'
}
finally {
	if ((Test-Path -LiteralPath $hidden) -and -not (Test-Path -LiteralPath $gzip)) { Move-Item -LiteralPath $hidden -Destination $gzip }
	Get-ChildItem -LiteralPath $res -Filter '*.gz.*.tmp' -File | Remove-Item -Force
	if (-not (Test-TrackedIdentical)) { & git -C $repo checkout -- @tracked }
}

# Recovery: with gzip.exe back, the next build succeeds again.
$code = Invoke-CustomBuild 'recovery'
Add-Result 'build recovers once gzip.exe is back' (($code -eq 0) -and (Test-TrackedIdentical)) "MSBuild exit code $code"

$failed = @($results | Where-Object { $_.result -eq 'FAIL' })
if ($env:GITHUB_STEP_SUMMARY) {
	$lines = @("### Gzip resource build check ($Platform $Configuration): $(if ($failed.Count) { 'FAIL' } else { 'PASS' })", '', '| Check | Result | Detail |', '| --- | --- | --- |') +
		@($results | ForEach-Object { "| $($_.name) | $($_.result) | $($_.detail -replace '\|', '/') |" })
	[IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, ($lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
}
if ($failed.Count) { exit 1 }
