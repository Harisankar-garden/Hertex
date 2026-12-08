<#
.SYNOPSIS
    Signs the Windows agent release payload (and optionally the Inno Setup
    installer) with signtool.exe.

.DESCRIPTION
    Phase 7.4. Signs every publish artifact inside -PayloadPath that matches
    -Include, optionally signs the built setup executable, and then verifies
    every artifact with 'signtool verify /pa /v'.

    The signing certificate is supplied in one of two ways:

      * -CertificatePath <pfx> together with -CertificatePassword or the
        ESP_SIGNING_PFX_PASSWORD environment variable.
      * -CertificateThumbprint <thumbprint> for a certificate that already
        lives in the current user's or the local machine's My store.

    The PFX password is never printed, logged, or written to disk; it is only
    forwarded to signtool.exe. Prefer the environment variable over the
    parameter so the secret does not end up in shell history or in a CI log.

    Signing is idempotent: re-running the script replaces the existing
    signature on each artifact.

.PARAMETER PayloadPath
    Directory holding the published payload. Default: dist/windows/app,
    resolved relative to the current working directory.

.PARAMETER InstallerPath
    Optional path to the built installer (.exe or .msi). It is signed after the
    payload files.

.PARAMETER CertificatePath
    Path to the code-signing certificate in PFX/PKCS#12 format.

.PARAMETER CertificatePassword
    Password for -CertificatePath. Falls back to the ESP_SIGNING_PFX_PASSWORD
    environment variable when omitted.

.PARAMETER CertificateThumbprint
    Thumbprint of a certificate that is already installed in the user's
    certificate store (used with signtool /sha1).

.PARAMETER TimestampUrl
    RFC 3161 timestamp service URL. Default: http://timestamp.digicert.com

.PARAMETER SignToolPath
    Full path to signtool.exe. When omitted the script looks for the Windows
    SDK copy under %ProgramFiles(x86)%\Windows Kits\10\bin\<version>\x64\ and
    then on PATH.

.PARAMETER Include
    Wildcard patterns of payload files to sign. Default: *.exe, *.dll, *.msi.

.PARAMETER Exclude
    Wildcard patterns of payload files to skip. Exclude wins over Include.
    Default: none.

.PARAMETER WhatIfMode
    Dry run. Prints the plan and the signtool command lines without
    executing them.

.PARAMETER AllowPasswordPrompt
    Allow signtool.exe to prompt for the PFX password on the console. Without
    this switch a missing password is an error, because an unattended run
    (a CI agent, for example) would otherwise hang on the prompt instead of
    failing.

.EXAMPLE
    .\sign-release.ps1 -PayloadPath dist\windows\app `
        -InstallerPath dist\windows\EndpointSecurityAgentSetup-0.1.0-win-x64.exe `
        -CertificatePath C:\certs\release.pfx

.EXAMPLE
    $env:ESP_SIGNING_PFX_PASSWORD = '<pfx password>'
    .\sign-release.ps1 -CertificatePath C:\certs\release.pfx -WhatIfMode

.EXAMPLE
    .\sign-release.ps1 -CertificateThumbprint 1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$PayloadPath = 'dist/windows/app',
    [string]$InstallerPath = '',
    [string]$CertificatePath = '',
    [string]$CertificatePassword = '',
    [string]$CertificateThumbprint = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string]$SignToolPath = '',
    [string[]]$Include = @('*.exe', '*.dll', '*.msi'),
    [string[]]$Exclude = @(),
    [switch]$WhatIfMode,
    [switch]$AllowPasswordPrompt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# signtool.exe reports problems through its exit code. Make sure PowerShell
# does not turn a non-zero exit code into a terminating error before we can
# inspect $LASTEXITCODE ourselves. (The preference only exists on
# PowerShell 7.3+ and is off by default; it is disabled here explicitly.)
if (Get-Variable -Name 'PSNativeCommandUseErrorActionPreference' -Scope 'Global' -ErrorAction SilentlyContinue) {
    Set-Variable -Name 'PSNativeCommandUseErrorActionPreference' -Value $false
}

function Invoke-NativeTool {
    <#
        Runs a native tool, echoes its output, and returns its exit code.
    #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @()
    )

    # Native stderr lines are merged into the output below; keep them from
    # becoming terminating errors while the tool is running.
    $ErrorActionPreference = 'Continue'

    $output = & $FilePath @Arguments 2>&1

    # $LASTEXITCODE holds the exit code of the native command. PowerShell sets
    # it in the scope that ran the command, which is this function's scope, so
    # a plain reference resolves to the right value. Strict mode turns a
    # missing variable into an error, hence the try/catch.
    $exitCode = 0
    try { $exitCode = [int]$LASTEXITCODE } catch { $exitCode = 0 }

    foreach ($line in @($output)) {
        if ($null -eq $line) { continue }
        Write-Host "    $line"
    }

    return $exitCode
}

function Format-CommandLine {
    <#
        Renders a command line for display, replacing the secret with ***.
    #>
    param(
        [Parameter(Mandatory)][string]$Tool,
        [string[]]$Arguments = @(),
        [string]$Secret = ''
    )

    $parts = @()
    foreach ($arg in $Arguments) {
        if ((-not [string]::IsNullOrEmpty($Secret)) -and ($arg -eq $Secret)) {
            $parts += '***'
        }
        elseif ($arg -match '\s') {
            $parts += ('"{0}"' -f $arg)
        }
        else {
            $parts += $arg
        }
    }

    return ('"{0}" {1}' -f $Tool, ($parts -join ' '))
}

function Update-IntegrityManifest {
    <#
        Re-pins the hashes of the shipped binaries after signing.

        Signing rewrites the executable, so the hashes the publisher pinned
        before signing are stale. The watchdog compares the installed files
        against this manifest, so it has to be regenerated after the last
        mutation of the payload.
    #>
    param(
        [Parameter(Mandatory)][string]$Directory,
        [string]$ManifestName = 'agent-integrity.json'
    )

    $manifestPath = Join-Path $Directory $ManifestName
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        Write-Warning "No integrity manifest was found at '$manifestPath'; the hashes were not re-pinned."
        return
    }

    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($null -eq $manifest -or $null -eq $manifest.files) {
        throw "The integrity manifest '$manifestPath' is not readable as a manifest."
    }

    $updated = @()
    foreach ($entry in $manifest.files) {
        $path = Join-Path $Directory $entry.file_name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "The payload is incomplete: '$($entry.file_name)' is missing, so the integrity manifest cannot be re-pinned."
        }

        $updated += [ordered]@{
            file_name  = $entry.file_name
            sha256     = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
            size_bytes = (Get-Item -LiteralPath $path).Length
        }
    }

    $replacement = [ordered]@{ version = 1; files = @($updated) }
    $replacement | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    Write-Host "Re-pinned the hashes of $($updated.Count) binaries in '$ManifestName'."
}

function Resolve-SignTool {
    <#
        Finds signtool.exe: explicit path first, then the Windows SDK, then PATH.
    #>
    param([string]$ExplicitPath = '')

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "signtool.exe was not found at '$ExplicitPath'. Pass the full path to the Windows SDK signtool.exe."
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    # Windows SDK layout: %ProgramFiles(x86)%\Windows Kits\10\bin\<version>\x64\signtool.exe
    $kitRoots = @()
    $programFilesRoots = @(
        [System.Environment]::GetEnvironmentVariable('ProgramFiles(x86)'),
        [System.Environment]::GetEnvironmentVariable('ProgramFiles')
    )
    foreach ($base in $programFilesRoots) {
        if ([string]::IsNullOrWhiteSpace($base)) { continue }
        $binRoot = Join-Path $base 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $binRoot) {
            $kitRoots += $binRoot
        }
    }

    $candidates = @()
    foreach ($root in $kitRoots) {
        $versionDirs = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)
        foreach ($dir in $versionDirs) {
            $tool = Join-Path $dir.FullName 'x64\signtool.exe'
            if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { continue }

            # SDK bin folders are named after the kit version (for example
            # 10.0.22621.0). Fall back to 0.0 when the name is not a version.
            $sortKey = [version]'0.0'
            try { $sortKey = [version]$dir.Name } catch { $sortKey = [version]'0.0' }

            $candidates += [PSCustomObject]@{
                Version  = $sortKey
                FullName = $tool
            }
        }
    }

    if ($candidates.Count -gt 0) {
        $selected = $candidates | Sort-Object -Property 'Version' -Descending | Select-Object -First 1
        return $selected.FullName
    }

    $onPath = Get-Command -Name 'signtool.exe' -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($onPath) {
        return $onPath.Source
    }

    throw 'signtool.exe was not found. Install the Windows 10/11 SDK (the "Windows SDK" optional feature / SignTool) or the Visual Studio build tools, then re-run with -SignToolPath "C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\signtool.exe".'
}

function Find-CertificateInStore {
    <#
        Looks for a certificate with the given thumbprint in the My stores.
        Returns the certificate and the store it was found in.
    #>
    param([Parameter(Mandatory)][string]$Thumbprint)

    $stores = @(
        [PSCustomObject]@{ Path = 'Cert:\CurrentUser\My'; Machine = $false },
        [PSCustomObject]@{ Path = 'Cert:\LocalMachine\My'; Machine = $true }
    )

    foreach ($store in $stores) {
        if (-not (Test-Path -LiteralPath $store.Path)) { continue }
        $found = @(Get-ChildItem -LiteralPath $store.Path -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $Thumbprint })
        if ($found.Count -gt 0) {
            return [PSCustomObject]@{
                Certificate = $found[0]
                Machine     = $store.Machine
                StorePath   = $store.Path
            }
        }
    }

    return $null
}

function New-SignArguments {
    <#
        Builds the signtool sign argument list for one artifact.
    #>
    param(
        [Parameter(Mandatory)][string]$File,
        [Parameter(Mandatory)][string]$Timestamp,
        [string]$Pfx = '',
        [string]$Password = '',
        [string]$Thumbprint = '',
        [switch]$MachineStore
    )

    # /fd SHA256   -> SHA-256 file digest
    # /tr <url>    -> RFC 3161 timestamp server
    # /td SHA256   -> SHA-256 timestamp digest
    $signArguments = @('sign', '/fd', 'SHA256', '/tr', $Timestamp, '/td', 'SHA256', '/v')

    if (-not [string]::IsNullOrWhiteSpace($Pfx)) {
        $signArguments += @('/f', $Pfx)
        if (-not [string]::IsNullOrEmpty($Password)) {
            $signArguments += @('/p', $Password)
        }
    }
    else {
        $signArguments += @('/sha1', $Thumbprint)
        if ($MachineStore) {
            $signArguments += '/sm'
        }
    }

    $signArguments += $File
    return $signArguments
}

function Test-PatternMatch {
    <#
        True when the file name or its path relative to the payload root
        matches one of the wildcard patterns.
    #>
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$RelativePath,
        [string[]]$Patterns = @()
    )

    foreach ($pattern in $Patterns) {
        if ($Name -like $pattern) { return $true }
        if ($RelativePath -like $pattern) { return $true }
    }

    return $false
}

# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    throw 'sign-release.ps1 requires Windows: signtool.exe ships with the Windows SDK and is not available on Linux/macOS.'
}

if ([string]::IsNullOrWhiteSpace($TimestampUrl)) {
    throw '-TimestampUrl must not be empty.'
}

$includePatterns = @($Include | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($includePatterns.Count -eq 0) {
    throw '-Include must contain at least one wildcard pattern (for example *.exe,*.dll,*.msi).'
}
$excludePatterns = @($Exclude | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

if (-not (Test-Path -LiteralPath $PayloadPath -PathType Container)) {
    throw "Payload directory '$PayloadPath' was not found. Run 'make agent-publish' (scripts/publish-windows.sh) first."
}
$payloadRoot = (Resolve-Path -LiteralPath $PayloadPath).Path

$installerFile = ''
if (-not [string]::IsNullOrWhiteSpace($InstallerPath)) {
    if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
        throw "Installer '$InstallerPath' was not found. Pass the path of the built setup .exe/.msi, or omit -InstallerPath."
    }
    $installerFile = (Resolve-Path -LiteralPath $InstallerPath).Path
}

# Certificate selection: PFX file or certificate-store thumbprint, never both.
if (-not [string]::IsNullOrWhiteSpace($CertificatePath) -and -not [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
    throw 'Specify either -CertificatePath (a PFX file) or -CertificateThumbprint (a store certificate), not both.'
}
if ([string]::IsNullOrWhiteSpace($CertificatePath) -and [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
    throw 'A signing certificate is required: pass -CertificatePath <pfx> or -CertificateThumbprint <thumbprint>.'
}

$pfxFile = ''
$pfxPassword = ''
$storeThumbprint = ''
$storeIsMachine = $false

if (-not [string]::IsNullOrWhiteSpace($CertificatePath)) {
    if (-not (Test-Path -LiteralPath $CertificatePath -PathType Leaf)) {
        throw "Certificate file '$CertificatePath' was not found."
    }
    $pfxFile = (Resolve-Path -LiteralPath $CertificatePath).Path

    $pfxPassword = $CertificatePassword
    if ([string]::IsNullOrEmpty($pfxPassword)) {
        $envPassword = [System.Environment]::GetEnvironmentVariable('ESP_SIGNING_PFX_PASSWORD')
        if (-not [string]::IsNullOrEmpty($envPassword)) {
            $pfxPassword = $envPassword
        }
    }

    if ([string]::IsNullOrEmpty($pfxPassword)) {
        if (-not $AllowPasswordPrompt) {
            # signtool.exe prompts for the password when /p is omitted. An
            # unattended run would block on that prompt forever, so fail with
            # an actionable message instead.
            throw 'No PFX password was supplied. Pass -CertificatePassword, set the ESP_SIGNING_PFX_PASSWORD environment variable, or add -AllowPasswordPrompt if an interactive prompt is intended.'
        }

        Write-Warning 'No PFX password was supplied; signtool.exe will prompt for it.'
    }
}
else {
    $storeThumbprint = ($CertificateThumbprint -replace '[\s]', '').ToUpperInvariant()
    if ($storeThumbprint -notmatch '^[0-9A-F]{40}$') {
        throw "Invalid -CertificateThumbprint '$CertificateThumbprint'. Expected the 40-character SHA-1 thumbprint as shown by certmgr (spaces are allowed)."
    }

    $storeCert = Find-CertificateInStore -Thumbprint $storeThumbprint
    if ($null -eq $storeCert) {
        throw "No certificate with thumbprint $storeThumbprint was found in Cert:\CurrentUser\My or Cert:\LocalMachine\My. Import the PFX first (for example: Import-PfxCertificate -FilePath cert.pfx -CertStoreLocation Cert:\CurrentUser\My)."
    }
    $storeIsMachine = [bool]$storeCert.Machine
    Write-Host "Using certificate '$($storeCert.Certificate.Subject)' (thumbprint $storeThumbprint) from $($storeCert.StorePath)."
}

$signTool = Resolve-SignTool -ExplicitPath $SignToolPath

# ---------------------------------------------------------------------------
# Build the artifact list
# ---------------------------------------------------------------------------

$artifacts = @()

$payloadFiles = @(Get-ChildItem -LiteralPath $payloadRoot -Recurse -File -Force -ErrorAction SilentlyContinue)
foreach ($file in $payloadFiles) {
    $relative = $file.FullName.Substring($payloadRoot.Length).TrimStart([char[]]@('\', '/'))
    if (-not (Test-PatternMatch -Name $file.Name -RelativePath $relative -Patterns $includePatterns)) { continue }
    if ($excludePatterns.Count -gt 0 -and (Test-PatternMatch -Name $file.Name -RelativePath $relative -Patterns $excludePatterns)) { continue }
    $artifacts += [PSCustomObject]@{
        Label = $relative
        Path  = $file.FullName
    }
}

if ($artifacts.Count -eq 0) {
    Write-Warning "No payload file matched the include patterns ($($includePatterns -join ', '))."
}

if (-not [string]::IsNullOrEmpty($installerFile)) {
    # Do not sign the same file twice when the installer happens to live
    # inside the payload directory (it would already match the include
    # patterns).
    $alreadyIncluded = $false
    foreach ($artifact in $artifacts) {
        if ([string]::Equals($artifact.Path, $installerFile, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyIncluded = $true
            break
        }
    }

    if ($alreadyIncluded) {
        Write-Host "The installer '$installerFile' is already part of the payload; it will not be signed twice."
    }
    else {
        $artifacts += [PSCustomObject]@{
            Label = 'installer: ' + (Split-Path -Leaf $installerFile)
            Path  = $installerFile
        }
    }
}

if ($artifacts.Count -eq 0) {
    throw 'Nothing to sign: the payload matched no files and no -InstallerPath was given.'
}

# ---------------------------------------------------------------------------
# Sign and verify
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Endpoint Security Agent release signing'
Write-Host "  Payload:      $payloadRoot"
if ($installerFile) { Write-Host "  Installer:    $installerFile" }
Write-Host "  signtool:     $signTool"
Write-Host "  Timestamp:    $TimestampUrl"
Write-Host "  Include:      $($includePatterns -join ', ')"
if ($excludePatterns.Count -gt 0) { Write-Host "  Exclude:      $($excludePatterns -join ', ')" }
if ($pfxFile) {
    $certificateDescription = "PFX $pfxFile"
}
else {
    $certificateDescription = "store thumbprint $storeThumbprint"
}
Write-Host "  Certificate:  $certificateDescription"
if ($WhatIfMode) { Write-Host '  Mode:         DRY RUN (-WhatIfMode), nothing is signed.' }
Write-Host ''

$results = @()
$failures = @()

foreach ($artifact in $artifacts) {
    Write-Host "Artifact: $($artifact.Label)"

    $signArguments = @(New-SignArguments -File $artifact.Path -Timestamp $TimestampUrl `
        -Pfx $pfxFile -Password $pfxPassword -Thumbprint $storeThumbprint `
        -MachineStore:$storeIsMachine)

    $secret = ''
    if (-not [string]::IsNullOrEmpty($pfxPassword)) { $secret = $pfxPassword }
    Write-Host ('  ' + (Format-CommandLine -Tool $signTool -Arguments $signArguments -Secret $secret))

    $signExit = 0
    $signError = ''

    if ($WhatIfMode) {
        Write-Host '    [dry run] sign command not executed.'
    }
    else {
        try {
            $signExit = Invoke-NativeTool -FilePath $signTool -Arguments $signArguments
        }
        catch {
            $signError = $_.Exception.Message
            $signExit = 1
        }

        if ($signExit -ne 0) {
            $signError = "signtool sign failed (exit $signExit)."
            Write-Host "    $signError"
        }
    }

    # Verification: 'signtool verify /pa /v' checks the publisher policy and
    # the embedded signature of the artifact.
    $verifyExit = $null
    $verifyResult = 'not run'
    $verifyArguments = @('verify', '/pa', '/v', $artifact.Path)
    Write-Host ('  ' + (Format-CommandLine -Tool $signTool -Arguments $verifyArguments))

    if ($WhatIfMode) {
        $verifyResult = 'not run (dry run)'
    }
    else {
        try {
            $verifyExit = Invoke-NativeTool -FilePath $signTool -Arguments $verifyArguments
        }
        catch {
            $verifyExit = 1
        }

        if ($verifyExit -eq 0) {
            $verifyResult = 'verified'
        }
        else {
            $verifyResult = "FAILED (exit $verifyExit)"
        }
    }

    # Signature and timestamp presence, read from the file itself.
    $signed = 'No'
    $timestamped = 'No'
    $signatureStatus = 'unknown'

    if (-not $WhatIfMode) {
        $signature = $null
        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $artifact.Path
        }
        catch {
            Write-Host "    Could not read the Authenticode signature: $($_.Exception.Message)"
        }

        if ($null -ne $signature) {
            $signatureStatus = [string]$signature.Status
            if ($null -ne $signature.SignerCertificate) {
                $signed = 'Yes'
            }
            if ($null -ne $signature.TimeStamperCertificate) {
                $timestamped = 'Yes'
            }
            Write-Host "    Authenticode status: $signatureStatus"
        }
    }
    else {
        $signed = 'planned'
        $timestamped = 'n/a'
        $signatureStatus = 'n/a'
    }
    $results += [PSCustomObject]@{
        Artifact     = $artifact.Label
        Signed       = $signed
        Timestamp    = $timestamped
        Verification = $verifyResult
        Status       = $signatureStatus
    }

    if (-not $WhatIfMode) {
        if ($signExit -ne 0) {
            $failures += "$($artifact.Label): $signError"
        }
        if ($signed -ne 'Yes') {
            $failures += "$($artifact.Label): no Authenticode signature found."
        }
        if ($verifyExit -ne 0) {
            $failures += "$($artifact.Label): signtool verify failed (exit $verifyExit)."
        }
        elseif ($timestamped -ne 'Yes') {
            Write-Warning "$($artifact.Label): signed but no RFC 3161 timestamp was found."
        }
    }
}

Write-Host ''
Write-Host 'Signing summary'
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

if ($WhatIfMode) {
    Write-Host 'Dry run complete: no file was modified.'
    return
}

if ($failures.Count -gt 0) {
    foreach ($failure in $failures) {
        Write-Host "  FAIL: $failure"
    }
    throw "Signing completed with $($failures.Count) problem(s). The release must not be published until every artifact is signed and verifies."
}

Write-Host "All $($results.Count) artifact(s) are signed and verify successfully."

# Signing rewrote the binaries, so the hashes the publisher pinned are stale.
# Re-pin them now: the watchdog verifies the installed files against this
# manifest, and the installer verifies the payload against it before copying
# anything into Program Files.
Update-IntegrityManifest -Directory $payloadRoot

Write-Host 'Signed artifacts:'
foreach ($artifact in $artifacts) {
    Write-Host "  $($artifact.Path)"
}
