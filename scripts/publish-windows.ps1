<#
.SYNOPSIS
    Publishes the endpoint agent for Windows (win-x64) and stages a portable
    payload in dist\windows\app.

.DESCRIPTION
    Windows-native equivalent of scripts/publish-windows.sh. Run from the
    repository root:

        powershell -ExecutionPolicy Bypass -File scripts\publish-windows.ps1

    Requires the .NET 8 SDK. The resulting payload is what
    deploy\windows\EndpointAgent.iss packages into a setup .exe.
#>
[CmdletBinding()]
param(
    [string]$Version = '0.1.0',
    # Resolved below: $PSScriptRoot is not reliably populated while parameter
    # defaults are evaluated (Windows PowerShell 5.1), which made the CI step
    # fail with "Cannot bind argument to parameter 'Path' because it is an
    # empty string".
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $root 'dist\windows'
}
$outDir = [System.IO.Path]::GetFullPath($OutDir)
$appDir = Join-Path $outDir 'app'
$workDir = Join-Path $outDir '.publish'

function Publish-Project {
    param([string]$Project, [string]$Destination)

    Write-Host "==> publishing $Project (win-x64, self-contained, single file)"
    & dotnet publish (Join-Path $root "endpoint-agent\$Project\$Project.csproj") `
        -c Release `
        -p:PublishProfile=win-x64 `
        -p:Version=$Version `
        -o $Destination `
        --nologo
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $Project" }
}

if (Test-Path -LiteralPath $workDir) { Remove-Item -LiteralPath $workDir -Recurse -Force }
if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force }
# Older payloads staged the UI/watchdog skeletons in extras/; drop any stale
# copy so it cannot be mistaken for the installed payload.
$extrasDir = Join-Path $outDir 'extras'
if (Test-Path -LiteralPath $extrasDir) { Remove-Item -LiteralPath $extrasDir -Recurse -Force }
New-Item -ItemType Directory -Path $appDir -Force | Out-Null

Publish-Project Agent.Service (Join-Path $workDir 'service')
Publish-Project Agent.UI (Join-Path $workDir 'ui')
Publish-Project Agent.Watchdog (Join-Path $workDir 'watchdog')

# All three processes share one flat payload directory. The installer
# (deploy\windows\EndpointAgent.iss) and install-agent.ps1 expect this layout:
#   Agent.Service.exe   Windows service
#   Agent.Watchdog.exe  second Windows service (SCM recovery)
#   Agent.UI.exe        user-session status UI
Copy-Item (Join-Path $workDir 'service\Agent.Service.exe') $appDir -Force
Copy-Item (Join-Path $workDir 'service\appsettings.json') $appDir -Force
Copy-Item (Join-Path $workDir 'watchdog\Agent.Watchdog.exe') $appDir -Force
Copy-Item (Join-Path $workDir 'ui\Agent.UI.exe') $appDir -Force
Copy-Item (Join-Path $root 'deploy\windows\install-agent.ps1') $appDir -Force
Copy-Item (Join-Path $root 'deploy\windows\uninstall-agent.ps1') $appDir -Force
Copy-Item (Join-Path $root 'deploy\windows\README.txt') $appDir -Force

# Pin the hashes of the shipped binaries. The installer copies this manifest
# into the install directory and the watchdog verifies the installed files
# against it, so a binary that is replaced after installation is reported.
# appsettings.json is deliberately not pinned: it is meant to be edited.
$integrityFiles = @('Agent.Service.exe', 'Agent.Watchdog.exe', 'Agent.UI.exe')
$integrityEntries = foreach ($file in $integrityFiles) {
    $path = Join-Path $appDir $file
    if (-not (Test-Path -LiteralPath $path)) { throw "expected $file in $appDir" }
    [ordered]@{
        file_name  = $file
        sha256     = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
        size_bytes = (Get-Item -LiteralPath $path).Length
    }
}

$integrity = [ordered]@{ version = 1; files = @($integrityEntries) }
$integrity | ConvertTo-Json -Depth 4 | Set-Content `
    -LiteralPath (Join-Path $appDir 'agent-integrity.json') `
    -Encoding UTF8
Write-Host "==> pinned the hashes of $($integrityFiles.Count) binaries"

Remove-Item -LiteralPath $workDir -Recurse -Force

$zip = Join-Path $outDir "HertexAgent-$Version-win-x64.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $appDir '*') -DestinationPath $zip -CompressionLevel Optimal

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
"$hash  $(Split-Path -Leaf $zip)" | Set-Content -LiteralPath "$zip.sha256" -Encoding ASCII

Write-Host ''
Write-Host "Payload: $appDir"
Write-Host "Archive: $zip"
Write-Host "SHA256:  $hash"
Write-Host ''
Write-Host 'Build the installer on Windows with Inno Setup 6:'
Write-Host "  ISCC.exe `"$root\deploy\windows\EndpointAgent.iss`""
