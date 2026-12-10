#Requires -Version 7.0
<#
.SYNOPSIS
  Check what a portable tree and the installer actually ship.

.DESCRIPTION
  - The portable tree holds no file that Preview 2 must not redistribute
    (LibGFL and the GFL plugins, #404), at any depth.
  - With -BuildLog, the installer holds none either. The list comes from the
    "Compressing:" lines Inno Setup (ISCC) writes to the MSBuild log; a log
    without any such line fails, because the installer was then not inspected.
  - The UnRAR DLL of the platform (Plugins\Unrar64.dll or Plugins\Unrar.dll)
    is in the portable tree and, with -BuildLog, in the installer. With
    -MinUnrarVersion, the installer's copy is at least that version.

  Each check prints PASS or FAIL; the script exits 1 when one fails.
  Self-test: pwsh scripts/release/verify-package-contents.selftest.ps1
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $true)]
	[string]$PortableDir,

	[Parameter(Mandatory = $true)]
	[ValidateSet('x64', 'Win32')]
	[string]$Platform,

	[string]$BuildLog,

	[string]$MinUnrarVersion
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Not redistributable in Preview 2 packages (#404: the XnView LibGFL header
# forbids commercial redistribution without agreement).
$forbiddenPattern = '^(LibGFL[^\\/]*\.dll|GFLImageServices\.dll|GFLLibraryBuilder\.dll)$'
$unrarName = if ($Platform -eq 'x64') { 'Unrar64.dll' } else { 'Unrar.dll' }
$failed = $false

function Write-Check([string]$Status, [string]$Message)
{
	Write-Host ("{0,-4}  {1}" -f $Status, $Message)
	if ($Status -eq 'FAIL')
	{
		$script:failed = $true
	}
}

if (-not (Test-Path -LiteralPath $PortableDir -PathType Container))
{
	Write-Check 'FAIL' "portable tree not found: $PortableDir"
	exit 1
}
$root = (Resolve-Path -LiteralPath $PortableDir).Path

$portableFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File)
$hits = @($portableFiles | Where-Object { $_.Name -match $forbiddenPattern } |
	ForEach-Object { [System.IO.Path]::GetRelativePath($root, $_.FullName) })
if ($hits.Count -gt 0)
{
	Write-Check 'FAIL' ("portable tree ships non-redistributable files: {0}" -f ($hits -join ', '))
}
else
{
	Write-Check 'PASS' "portable tree: no LibGFL or GFL plugin ($($portableFiles.Count) files)"
}

$unrar = Join-Path $root (Join-Path 'Plugins' $unrarName)
if (Test-Path -LiteralPath $unrar -PathType Leaf)
{
	Write-Check 'PASS' "portable tree: Plugins\$unrarName present"
}
else
{
	Write-Check 'FAIL' "portable tree: Plugins\$unrarName missing"
}

if ($BuildLog)
{
	if (-not (Test-Path -LiteralPath $BuildLog -PathType Leaf))
	{
		Write-Check 'FAIL' "build log not found: $BuildLog"
	}
	else
	{
		# ISCC: "Compressing: <path>   (<file version>)"; the version is optional.
		$entries = @(Select-String -LiteralPath $BuildLog -Pattern 'Compressing:\s+(?<path>.+?)(\s{2,}\((?<ver>[0-9.]+)\))?\s*$' |
			ForEach-Object {
				$path = $_.Matches[0].Groups['path'].Value.Trim()
				[pscustomobject]@{
					Name    = ($path -split '[\\/]')[-1]
					Path    = $path
					Version = $_.Matches[0].Groups['ver'].Value
				}
			})
		if ($entries.Count -eq 0)
		{
			Write-Check 'FAIL' "installer: no ISCC 'Compressing:' line in $BuildLog, so its content was not inspected"
		}
		else
		{
			$setupHits = @($entries | Where-Object { $_.Name -match $forbiddenPattern } | ForEach-Object Path | Sort-Object -Unique)
			if ($setupHits.Count -gt 0)
			{
				Write-Check 'FAIL' ("installer ships non-redistributable files: {0}" -f ($setupHits -join ', '))
			}
			else
			{
				Write-Check 'PASS' "installer: no LibGFL or GFL plugin ($($entries.Count) compressed entries)"
			}

			$setupUnrar = @($entries | Where-Object { $_.Name -ieq $unrarName })
			if ($setupUnrar.Count -eq 0)
			{
				Write-Check 'FAIL' "installer: $unrarName missing"
			}
			else
			{
				$versions = @($setupUnrar | ForEach-Object Version | Sort-Object -Unique)
				Write-Check 'PASS' ("installer: {0} present (version {1})" -f $unrarName, ($versions -join ', '))
				if ($MinUnrarVersion)
				{
					$low = @($versions | Where-Object { -not $_ -or [version]$_ -lt [version]$MinUnrarVersion })
					if ($low.Count -gt 0)
					{
						Write-Check 'FAIL' ("installer: {0} version {1} is below {2}" -f $unrarName, ($versions -join ', '), $MinUnrarVersion)
					}
					else
					{
						Write-Check 'PASS' "installer: $unrarName is at least $MinUnrarVersion"
					}
				}
			}
		}
	}
}

if ($failed)
{
	Write-Host 'verify-package-contents: FAIL'
	exit 1
}
Write-Host 'verify-package-contents: PASS'
exit 0
