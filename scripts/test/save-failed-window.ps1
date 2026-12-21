#Requires -Version 5.1
# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
    Save only the failed Envy window during an isolated GitHub-hosted run.
    The caller decides how to report an unavailable window. Never upload here.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [int] $ProcessId,
    [Parameter(Mandatory)] [string] $BinaryPath,
    [Parameter(Mandatory)] [string] $ReportDir,
    [Parameter(Mandatory)] [ValidatePattern('^[a-zA-Z0-9_-]+\z')] [string] $Label
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows') {
    throw 'Window capture requires an isolated GitHub-hosted Windows runner.'
}
$binary = Get-Item -LiteralPath $BinaryPath
$process = Get-Process -Id $ProcessId
if ($binary.Name -ne 'Envy.exe' -or $process.Path -ne $binary.FullName) {
    throw 'Window owner does not match the selected Envy binary.'
}
$window = $process.MainWindowHandle
if ($window -eq [IntPtr]::Zero) { throw 'No Envy window is available.' }
Add-Type -AssemblyName System.Drawing
if (-not ('EnvyWindowCapture' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EnvyWindowCapture
{
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr window, IntPtr context, uint flags);
}
'@
}
$rect = New-Object EnvyWindowCapture+Rect
if (-not [EnvyWindowCapture]::GetWindowRect($window, [ref]$rect)) {
    throw 'Cannot read the Envy window bounds.'
}
$width = $rect.Right - $rect.Left
$height = $rect.Bottom - $rect.Top
if ($width -lt 1 -or $height -lt 1 -or $width -gt 8192 -or $height -gt 8192) {
    throw 'Invalid window size.'
}
$file = "startup-smoke-$Label.png"
$target = Join-Path $ReportDir $file
$bitmap = [Drawing.Bitmap]::new($width, $height)
try {
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $context = $graphics.GetHdc()
        try {
            [uint32] $ownerId = 0
            [void][EnvyWindowCapture]::GetWindowThreadProcessId($window, [ref]$ownerId)
            if ($ownerId -ne $ProcessId -or $process.HasExited) { throw 'Window owner changed.' }
            if (-not [EnvyWindowCapture]::PrintWindow($window, $context, 2)) {
                throw 'Envy window capture failed.'
            }
        } finally { $graphics.ReleaseHdc($context) }
    } finally { $graphics.Dispose() }
    $stream = [IO.File]::Open($target, 'CreateNew', 'Write', 'None')
    try { $bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png) }
    finally { $stream.Dispose() }
    $file
} finally { $bitmap.Dispose() }
