#!/usr/bin/env pwsh
# Self-test for verify-package-contents.ps1 (no Windows/MSVC required).
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$verifyScript = Join-Path $PSScriptRoot 'verify-package-contents.ps1'
$pwsh = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('envy-package-selftest-' + [guid]::NewGuid().ToString('N'))
$failures = 0

function New-Tree([string]$Name, [string[]]$Files)
{
	$dir = Join-Path $tmp $Name
	foreach ($file in $Files)
	{
		$path = Join-Path $dir $file
		New-Item -ItemType Directory -Force -Path (Split-Path $path -Parent) | Out-Null
		Set-Content -LiteralPath $path -Value 'x'
	}
	return $dir
}

function New-Log([string]$Name, [string[]]$Lines)
{
	$path = Join-Path $tmp $Name
	Set-Content -LiteralPath $path -Value $Lines
	return $path
}

function Assert-Result([string]$Label, [int]$Expected, [string]$Needle, [string[]]$Arguments)
{
	$output = & $pwsh -NoProfile -File $verifyScript @Arguments 2>&1
	$text = ($output | ForEach-Object { "$_" }) -join "`n"
	if ($LASTEXITCODE -ne $Expected -or ($Needle -and -not $text.Contains($Needle)))
	{
		Write-Host "FAIL  $Label (exit $LASTEXITCODE, expected $Expected; wanted '$Needle')`n$text"
		$script:failures++
	}
	else
	{
		Write-Host "PASS  $Label"
	}
}

New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try
{
	$clean64 = New-Tree 'clean64' @('Envy.exe', 'Plugins/Unrar64.dll', 'Plugins/ImageViewer.dll')
	$clean32 = New-Tree 'clean32' @('Envy.exe', 'Plugins/Unrar.dll')
	$gflRoot = New-Tree 'gflroot' @('Envy.exe', 'LibGFL340.dll', 'Plugins/Unrar64.dll')
	$gflPlugin = New-Tree 'gflplugin' @('Envy.exe', 'Plugins/GFLImageServices.dll', 'Plugins/Unrar64.dll')
	$gflVariant = New-Tree 'gflvariant' @('Envy.exe', 'Plugins/legacy/libgfl-x86.DLL', 'Plugins/Unrar.dll')
	$noUnrar = New-Tree 'nounrar' @('Envy.exe', 'Plugins/ImageViewer.dll')

	$prefix = '2026-12-09T10:00:00.0000000Z     '
	$log571 = New-Log 'iscc571.log' @(
		"${prefix}Compressing: D:\a\Envy\Envy\Envy\Release x64\Envy.exe   (4.2.0.2)",
		"${prefix}Compressing: D:\a\Envy\Envy\Plugins\RARBuilder\Unrar64.dll   (5.71.1.3019)",
		"${prefix}Compressing: D:\a\Envy\Envy\Data\GeoIP.dat")
	$log730 = New-Log 'iscc730.log' @(
		'  Compressing: D:\a\Envy\Envy\Plugins\RARBuilder\Unrar64.dll   (7.30.2.2130)')
	$log32 = New-Log 'iscc32.log' @(
		'  Compressing: D:\a\Envy\Envy\Plugins\RARBuilder\Unrar.dll   (7.30.2.2130)')
	$logGfl = New-Log 'isccgfl.log' @(
		'  Compressing: D:\a\Envy\Envy\Plugins\RARBuilder\Unrar64.dll   (7.30.2.2130)',
		'  Compressing: D:\a\Envy\Envy\Services\LibGFL\x64\LibGFL340.dll   (3.11.0.0)')
	$logEmpty = New-Log 'nolines.log' @('Build succeeded.')

	Assert-Result 'clean x64 tree and installer pass' 0 'verify-package-contents: PASS' @('-PortableDir', $clean64, '-Platform', 'x64', '-BuildLog', $log571)
	Assert-Result 'clean Win32 tree uses Unrar.dll' 0 'Plugins\Unrar.dll present' @('-PortableDir', $clean32, '-Platform', 'Win32', '-BuildLog', $log32)
	Assert-Result 'portable tree check alone passes' 0 'verify-package-contents: PASS' @('-PortableDir', $clean64, '-Platform', 'x64')
	Assert-Result 'LibGFL at the portable root fails' 1 'LibGFL340.dll' @('-PortableDir', $gflRoot, '-Platform', 'x64')
	Assert-Result 'GFL plugin in the portable tree fails' 1 'GFLImageServices.dll' @('-PortableDir', $gflPlugin, '-Platform', 'x64')
	Assert-Result 'nested Win32 LibGFL variant fails' 1 'libgfl-x86.DLL' @('-PortableDir', $gflVariant, '-Platform', 'Win32')
	Assert-Result 'LibGFL in the installer fails' 1 'installer ships non-redistributable files' @('-PortableDir', $clean64, '-Platform', 'x64', '-BuildLog', $logGfl)
	Assert-Result 'log without ISCC lines fails closed' 1 'was not inspected' @('-PortableDir', $clean64, '-Platform', 'x64', '-BuildLog', $logEmpty)
	Assert-Result 'missing build log fails' 1 'build log not found' @('-PortableDir', $clean64, '-Platform', 'x64', '-BuildLog', (Join-Path $tmp 'absent.log'))
	Assert-Result 'missing UnRAR DLL fails' 1 'Unrar64.dll missing' @('-PortableDir', $noUnrar, '-Platform', 'x64')
	Assert-Result 'installer without the platform UnRAR fails' 1 'installer: Unrar.dll missing' @('-PortableDir', $clean32, '-Platform', 'Win32', '-BuildLog', $log571)
	Assert-Result 'old UnRAR below the minimum fails' 1 'below 7.0' @('-PortableDir', $clean64, '-Platform', 'x64', '-BuildLog', $log571, '-MinUnrarVersion', '7.0')
	Assert-Result 'new UnRAR meets the minimum' 0 'at least 7.0' @('-PortableDir', $clean64, '-Platform', 'x64', '-BuildLog', $log730, '-MinUnrarVersion', '7.0')
	Assert-Result 'missing portable tree fails' 1 'portable tree not found' @('-PortableDir', (Join-Path $tmp 'absent'), '-Platform', 'x64')
}
finally
{
	Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -gt 0)
{
	Write-Host "verify-package-contents.selftest: $failures failure(s)"
	exit 1
}
Write-Host 'verify-package-contents.selftest: PASS'
exit 0
