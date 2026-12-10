<#
.SYNOPSIS
    Builds the Hertex Agent payload and compiles the Inno Setup installer.

.DESCRIPTION
    Windows release entry point. Publishes the three agent projects for
    win-x64 (scripts\publish-windows.ps1), then compiles
    deploy\windows\EndpointAgent.iss with Inno Setup 6.

    Run from anywhere in the repository; paths are resolved relative to this
    script. Requires the .NET 8 SDK and Inno Setup 6.

    Signing is a separate step: run deploy\windows\sign-release.ps1 against the
    built installer (and payload) on the release agent.

.PARAMETER Version
    Version stamped into the payload and the installer filename. Default 0.1.0.

.PARAMETER IsccPath
    Full path to ISCC.exe. When omitted the usual Inno Setup 6 install
    locations are probed, then PATH.

.PARAMETER SkipPublish
    Reuse the payload already staged in dist\windows\app instead of publishing
    again. Useful when iterating on the .iss file.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\windows\build-installer.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\windows\build-installer.ps1 `
        -Version 1.2.3 -SkipPublish
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Version = '0.1.0',
    [string]$IsccPath = '',
    [switch]$SkipPublish
)

$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$iss = Join-Path $root 'deploy\windows\EndpointAgent.iss'
$appDir = Join-Path $root 'dist\windows\app'
$outDir = Join-Path $root 'dist\windows'

if (-not $SkipPublish) {
    Write-Host "==> publishing Hertex Agent $Version"
    & (Join-Path $root 'scripts\publish-windows.ps1') -Version $Version
    if ($LASTEXITCODE -ne 0) {
        throw "scripts\publish-windows.ps1 failed (exit $LASTEXITCODE)."
    }
}
elseif (-not (Test-Path -LiteralPath (Join-Path $appDir 'Agent.Service.exe'))) {
    throw "No payload at '$appDir'. Run without -SkipPublish first."
}

if (-not $IsccPath) {
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

    $IsccPath = $candidates | Select-Object -First 1
    if (-not $IsccPath) {
        $onPath = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($onPath) { $IsccPath = $onPath.Source }
    }
}

if (-not $IsccPath -or -not (Test-Path -LiteralPath $IsccPath)) {
    throw 'Inno Setup 6 (ISCC.exe) was not found. Install it or pass -IsccPath.'
}

# EndpointAgent.iss reads its version from the environment so the payload and
# the installer always carry the same value.
$env:AGENT_VERSION = $Version
Write-Host "==> compiling $iss with $IsccPath"
& $IsccPath $iss
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed (exit $LASTEXITCODE). See the compiler output above."
}

$installer = Join-Path $outDir "HertexAgentSetup-$Version-win-x64.exe"
if (-not (Test-Path -LiteralPath $installer)) {
    throw "Inno Setup reported success but '$installer' does not exist."
}

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash.ToLowerInvariant()
"$hash  $(Split-Path -Leaf $installer)" |
    Set-Content -LiteralPath "$installer.sha256" -Encoding ASCII

Write-Host ''
Write-Host 'Installer built.'
Write-Host "  Path:   $installer"
Write-Host "  SHA256: $hash"
Write-Host ''
Write-Host 'Sign it before distribution:'
Write-Host "  deploy\windows\sign-release.ps1 -InstallerPath `"$installer`" -CertificateThumbprint <thumbprint>"
