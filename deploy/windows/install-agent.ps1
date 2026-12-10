<#
.SYNOPSIS
    Installs the Hertex Agent, its watchdog service, and the UI on a
    standalone Windows PC.

.DESCRIPTION
    Copies the published agent binaries into Program Files, writes
    appsettings.json from the supplied parameters, registers two SCM services
    (HertexAgent and HertexAgentWatchdog), configures SCM
    recovery so the two services can re-raise each other, registers the
    Application event log sources, and starts both services.

    Run from an elevated PowerShell prompt. The published payload must sit
    next to this script (Agent.Service.exe, Agent.Watchdog.exe, Agent.UI.exe,
    appsettings.json) unless -SourceDir is supplied.

    Both services are real Windows service hosts: Agent.Service enrolls the
    endpoint and enforces the signed policy stream, and Agent.Watchdog
    supervises it through SCM and re-raises it if it stops.

.EXAMPLE
    .\install-agent.ps1 -Server 192.168.1.50 -Code HRTX1.eyJvIjoi...

.EXAMPLE
    .\install-agent.ps1 -ControlPlaneAddress https://cp.example.com:50051 `
        -OrgId 0f8f... -Jti 4f2c...

.EXAMPLE
    .\install-agent.ps1 -AllowInsecure -SkipStart
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$SourceDir = $PSScriptRoot,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Hertex Agent'),
    [string]$ControlPlaneAddress = 'https://localhost:50051',
    [string]$OrgId = '',
    [string]$Jti = '',
    [string]$KeyName = 'device-identity',
    [string]$ServerCaPath = '',
    [string]$Server = '',
    [string]$Code = '',
    [string]$PolicyPublicKey = '',
    [int]$EnrollmentRetrySeconds = 30,
    [switch]$AllowInsecure,
    [switch]$SkipStart,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# Keep these in sync with ServiceIdentity.Name in Agent.Service/Program.cs and
# with deploy/windows/EndpointAgent.iss / uninstall-agent.ps1.
$serviceName = 'HertexAgent'
$serviceDisplayName = 'Hertex Agent'
$serviceDescription = 'Enrolls this endpoint, maintains the policy stream, and enforces signed policy bundles.'

$watchdogServiceName = 'HertexAgentWatchdog'
$watchdogDisplayName = 'Hertex Agent Watchdog'
$watchdogDescription = 'Supervises the Hertex Agent service and reports tamper or binary-integrity failures.'

$eventLogName = 'Application'
# Microsoft.Extensions.Hosting.WindowsServices logs under the SCM service name,
# so these are the sources operators see in Event Viewer / Get-EventLog.
$eventLogSources = @($serviceName, $watchdogServiceName)

# Expands a compact join code issued by the Hertex console:
#   HRTX1.<base64url(JSON)>
# The payload carries the organisation, the enrollment token, the control-plane
# address, the org policy-signing public key (k) and the control-plane CA
# (c) with its SHA-256 fingerprint (f), so the operator normally passes only
# /CODE (or -Code).
function Expand-HertexJoinCode {
    param([Parameter(Mandatory)][string]$Value)

    if ($Value -notmatch '^HRTX1\.([A-Za-z0-9_-]+)$') {
        throw 'Invalid join code. Expected a value beginning with HRTX1.'
    }

    $base64 = $Matches[1].Replace('-', '+').Replace('_', '/')
    switch ($base64.Length % 4) {
        0 { }
        2 { $base64 += '==' }
        3 { $base64 += '=' }
        default { throw 'Invalid join code length.' }
    }

    $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($base64))
    return $json | ConvertFrom-Json
}

# Parses the certificates out of a PEM bundle without .NET 5's ImportFromPem,
# which Windows PowerShell 5.1 does not have.
function Get-CertificatesFromPem {
    param([Parameter(Mandatory)][string]$Pem)

    $certs = @()
    $blocks = [regex]::Matches(
        $Pem,
        '(?s)-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----')
    foreach ($block in $blocks) {
        $base64 = $block.Groups[1].Value -replace '\s', ''
        $der = [Convert]::FromBase64String($base64)
        $certs += New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$der)
    }
    return $certs
}

# The join code pins the CA bundle to the SHA-256 of one of its certificates.
# A bundle that was altered in transit must not become the agent's trust anchor.
function Assert-CertificateFingerprint {
    param([string]$Pem, [string]$Fingerprint)

    if (-not $Fingerprint) { return }
    $expected = ($Fingerprint -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($expected.Length -ne 64) {
        throw "The join code's CA fingerprint is not a SHA-256 hex digest."
    }

    $certs = @(Get-CertificatesFromPem -Pem $Pem)
    if ($certs.Count -eq 0) {
        throw "The join code's CA bundle contains no certificate."
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($cert in $certs) {
            $actual = (($sha.ComputeHash($cert.RawData)) |
                ForEach-Object { $_.ToString('x2') }) -join ''
            if ($actual -eq $expected) { return }
        }
    }
    finally {
        $sha.Dispose()
    }

    throw 'The join code CA bundle does not match the fingerprint it carries.'
}

$ServerCaPem = ''
$ServerCaFingerprint = ''

if ($Code) {
    $join = Expand-HertexJoinCode -Value $Code
    if ($join.o) { $OrgId = [string]$join.o }
    if ($join.j) { $Jti = [string]$join.j }
    if ($join.s -and -not $Server) { $ControlPlaneAddress = [string]$join.s }
    if ($join.k) { $PolicyPublicKey = [string]$join.k }
    if ($join.c) { $ServerCaPem = [string]$join.c }
    if ($join.f) { $ServerCaFingerprint = [string]$join.f }
    if ($join.i) { $AllowInsecure = $true }
}

if ($Server) { $ControlPlaneAddress = $Server }

# Accept a bare IP or hostname and fill in the conventional port. The operator
# should not have to remember ":50051".
if ($ControlPlaneAddress -notmatch '^https?://') {
    $ControlPlaneAddress = "https://$ControlPlaneAddress"
}
if ($ControlPlaneAddress -notmatch ':\d+(/|$)') {
    $ControlPlaneAddress = $ControlPlaneAddress.TrimEnd('/') + ':50051'
}
if ($ControlPlaneAddress -like 'http://*') {
    $AllowInsecure = $true
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This script must run from an elevated PowerShell prompt (Run as administrator).'
    }
}

function Register-AgentEventLogSource {
    param(
        [Parameter(Mandatory)][string]$Source,
        [string]$LogName = $eventLogName
    )

    try {
        if ([System.Diagnostics.EventLog]::SourceExists($Source)) {
            Write-Verbose "Event log source '$Source' is already registered."
            return
        }
    }
    catch {
        Write-Verbose "Could not query event log source '$Source': $($_.Exception.Message)"
    }

    try {
        New-EventLog -LogName $LogName -Source $Source -ErrorAction Stop
        Write-Host "Registered event log source '$Source' in '$LogName'."
        return
    }
    catch {
        Write-Warning "New-EventLog failed for '$Source' ($($_.Exception.Message)); trying eventcreate.exe."
    }

    # eventcreate.exe creates the source as a side effect of writing one entry.
    # It is available on every supported Windows version and needs no module.
    try {
        $logArg = $LogName.ToUpperInvariant()
        & eventcreate.exe /T INFORMATION /ID 1 /L $logArg `
            /SO $Source /D 'Hertex Agent event log source registration.' | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "eventcreate.exe exited with $LASTEXITCODE"
        }
        Write-Host "Registered event log source '$Source' via eventcreate.exe."
    }
    catch {
        Write-Warning "Could not register event log source '$Source': $($_.Exception.Message). Event output may be lost."
    }
}

function Stop-AndRemoveExistingService {
    param([Parameter(Mandatory)][string]$Name)

    $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $existing) { return }

    Write-Host "Removing existing service '$Name'..."
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        try { $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) } catch { }
    }

    & sc.exe delete $Name | Out-Null
    Start-Sleep -Seconds 2
}

function New-AgentService {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$BinaryPath,
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][string]$Description,
        [string[]]$DependsOn = @()
    )

    Write-Host "Registering service '$Name' -> $BinaryPath"

    # SCM can keep a just-deleted service in a pending state for a moment;
    # retry briefly instead of failing the whole install with error 1072.
    $registered = $false
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $params = @{
                Name           = $Name
                BinaryPathName = ('"{0}"' -f $BinaryPath)
                DisplayName    = $DisplayName
                StartupType    = 'Automatic'
            }
            New-Service @params | Out-Null
            $registered = $true
            break
        }
        catch {
            if ($attempt -eq 5) { throw }
            Start-Sleep -Seconds 2
        }
    }

    if (-not $registered) { throw "Failed to register service '$Name'." }

    & sc.exe description $Name $Description | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "sc.exe description failed for '$Name' (exit $LASTEXITCODE)."
    }

    & sc.exe sidtype $Name unrestricted | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "sc.exe sidtype failed for '$Name' (exit $LASTEXITCODE)."
    }

    if ($DependsOn.Count -gt 0) {
        # sc.exe config is used instead of New-Service -DependsOn so the
        # dependency is applied the same way on every supported PowerShell.
        & sc.exe config $Name depend= ($DependsOn -join '/') | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "sc.exe config depend= failed for '$Name' (exit $LASTEXITCODE)."
        }
    }
}

function Set-AgentServiceRecovery {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$PeerName
    )

    # Restart twice quickly, then back off, for the first day; reset the
    # failure counter after 24h of healthy operation. The third action
    # (run/60000) invokes the failure command, which starts the peer service
    # and re-raises this one, so the service and watchdog can restart each
    # other after a crash loop.
    #
    # Set actions and command in one sc.exe call: a later "sc failure" call
    # that omits one of them can clear it. The one-liner is Base64-encoded so
    # its spaces and quotes survive sc.exe's argument parser.
    # Start this service first, then the peer: the watchdog declares a
    # dependency on the main service, so the main service must be Running
    # before the watchdog can be started.
    $recoveryScript =
        "Start-Service -Name '$Name' -ErrorAction SilentlyContinue; " +
        "Start-Service -Name '$PeerName' -ErrorAction SilentlyContinue"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($recoveryScript))
    $failureCommand = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $encoded"
    & sc.exe failure $Name reset= 86400 actions= restart/5000/restart/15000/run/60000 command= $failureCommand | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "sc.exe failure failed for '$Name' (exit $LASTEXITCODE); SCM recovery may be incomplete."
    }

    # Treat any non-zero exit as a failure so the recovery actions (including
    # the peer restart) also run when the process dies early instead of
    # crashing outright.
    & sc.exe failureflag $Name 1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "sc.exe failureflag failed for '$Name' (exit $LASTEXITCODE)."
    }

    Write-Verbose "Recovery for '$Name': self-restart plus Start-Service '$PeerName' on failure."
}

# Restricts the per-machine state directory (device certificate, encrypted
# offline policy cache, DPAPI-protected cache key) to SYSTEM and the local
# Administrators group. The directory lives under ProgramData, whose default
# ACL lets every user read it; that is not acceptable for a trust anchor or a
# cached policy key, even when the key itself is DPAPI-protected.
function Protect-AgentStateDirectory {
    param([Parameter(Mandatory)][string]$Path)

    New-Item -ItemType Directory -Path $Path -Force | Out-Null

    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    & $icacls $Path /inheritance:r /grant:r `
        '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restrict permissions on '$Path' (icacls exit $LASTEXITCODE)."
    }
}

# Restricts a file to SYSTEM and the local Administrators group. Only the agent
# service (LocalSystem) needs the configuration and the pinned control-plane
# CA; leaving inherited Users:Read would let a standard user rewrite the trust
# anchor or point the agent at another control plane.
function Protect-AgentConfigFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    # *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators. The *SID form is
    # locale-independent, unlike "SYSTEM" / "BUILTIN\Administrators".
    & $icacls $Path /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restrict permissions on '$Path' (icacls exit $LASTEXITCODE)."
    }
}

function Test-PayloadIntegrity {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ManifestPath
    )

    # The manifest pins the hashes of the shipped binaries. A payload that does
    # not match it was corrupted or tampered with on the way here, and
    # installing it would pin a bad baseline for the watchdog.
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ($null -eq $manifest -or $manifest.files.Count -eq 0) {
        throw "The integrity manifest '$ManifestPath' does not list any files."
    }

    foreach ($entry in $manifest.files) {
        $path = Join-Path $Directory $entry.file_name
        if (-not (Test-Path -LiteralPath $path)) {
            throw "The payload is incomplete: '$($entry.file_name)' is missing."
        }

        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
        if ($actual -ne $entry.sha256.ToLowerInvariant()) {
            throw "The payload is corrupt: '$($entry.file_name)' does not match its pinned hash."
        }
    }

    Write-Host "Verified the pinned hashes of $($manifest.files.Count) payload binaries."
}

Assert-Administrator

$sourceExe = Join-Path $SourceDir 'Agent.Service.exe'
if (-not (Test-Path -LiteralPath $sourceExe)) {
    throw "Agent.Service.exe was not found in '$SourceDir'. Publish the agent first (make agent-publish)."
}

if ((Test-Path -LiteralPath $InstallDir) -and -not $Force) {
    Write-Host "Install directory exists; upgrading in place: $InstallDir"
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

# Verify the payload against the hashes the publisher pinned before anything
# is copied into Program Files. This runs before the existing services are
# stopped: a payload that fails verification must leave the currently
# installed (working) agent running rather than uninstalling it by accident.
$sourceManifest = Join-Path $SourceDir 'agent-integrity.json'
if (Test-Path -LiteralPath $sourceManifest) {
    Test-PayloadIntegrity -Directory $SourceDir -ManifestPath $sourceManifest
}
else {
    Write-Warning "No integrity manifest was found in '$SourceDir'; the watchdog cannot verify the installed binaries."
}

# An in-place upgrade has the old services running from the target directory,
# so Copy-Item would fail with "the file is in use". Stop and remove the old
# registrations before any binary is overwritten; the new registrations are
# created after the payload is staged. The watchdog depends on the main
# service, so it is removed first.
Stop-AndRemoveExistingService -Name $watchdogServiceName
Stop-AndRemoveExistingService -Name $serviceName

# Copy payload unless the installer already staged it in the target directory.
$resolvedSource = (Resolve-Path -LiteralPath $SourceDir).Path.TrimEnd('\')
$resolvedTarget = (Resolve-Path -LiteralPath $InstallDir).Path.TrimEnd('\')
if ($resolvedSource -ne $resolvedTarget) {
    foreach ($file in 'Agent.Service.exe', 'Agent.Watchdog.exe', 'Agent.UI.exe', 'appsettings.json', 'agent-integrity.json') {
        $from = Join-Path $SourceDir $file
        if (Test-Path -LiteralPath $from) {
            Copy-Item -LiteralPath $from -Destination (Join-Path $InstallDir $file) -Force
        }
        else {
            Write-Warning "Expected payload file '$file' was not found in '$SourceDir'."
        }
    }
}

# A join code carries the control-plane CA so the agent can pin the server
# certificate instead of trusting the machine store. Verify the advertised
# fingerprint before the bundle becomes the trust anchor.
if ($ServerCaPem) {
    Assert-CertificateFingerprint -Pem $ServerCaPem -Fingerprint $ServerCaFingerprint
    if (-not $ServerCaPath) {
        $ServerCaPath = Join-Path $InstallDir 'control-plane-ca.pem'
        [System.IO.File]::WriteAllText(
            $ServerCaPath, $ServerCaPem, (New-Object System.Text.UTF8Encoding($false)))
        Protect-AgentConfigFile -Path $ServerCaPath
        Write-Host "Pinned the control-plane CA at '$ServerCaPath'."
    }
}

# Persist configuration next to the executable. Environment variables
# (HERTEX_*, with legacy ENDPOINT_* still accepted) override these values at
# runtime.
$config = [ordered]@{
    Agent = [ordered]@{
        ControlPlaneAddress    = $ControlPlaneAddress
        OrgId                  = $OrgId
        Jti                    = $Jti
        KeyName                = $KeyName
        AllowInsecure          = [bool]$AllowInsecure
        ServerCaPath           = $ServerCaPath
        PolicySigningPublicKey = $PolicyPublicKey
        EnrollmentRetrySeconds = $EnrollmentRetrySeconds
    }
    Logging = [ordered]@{
        LogLevel = [ordered]@{
            Default                    = 'Information'
            'Microsoft.Hosting.Lifetime' = 'Information'
        }
    }
}

$configPath = Join-Path $InstallDir 'appsettings.json'
$json = $config | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($configPath, $json, (New-Object System.Text.UTF8Encoding($false)))
Protect-AgentConfigFile -Path $configPath

# Device certificate + offline policy cache. The cache is created on first
# service start; restricting the parent now means the files inherit the ACL.
Protect-AgentStateDirectory -Path (Join-Path $env:ProgramData 'HertexAgent')

# Register the Application log sources before the services start so the first
# log line is not dropped (and so non-admin readers can see them).
foreach ($source in $eventLogSources) {
    Register-AgentEventLogSource -Source $source
}

$serviceExe = Join-Path $InstallDir 'Agent.Service.exe'
New-AgentService -Name $serviceName `
    -BinaryPath $serviceExe `
    -DisplayName $serviceDisplayName `
    -Description $serviceDescription
Set-AgentServiceRecovery -Name $serviceName -PeerName $watchdogServiceName

$watchdogExe = Join-Path $InstallDir 'Agent.Watchdog.exe'
if (Test-Path -LiteralPath $watchdogExe) {
    New-AgentService -Name $watchdogServiceName `
        -BinaryPath $watchdogExe `
        -DisplayName $watchdogDisplayName `
        -Description $watchdogDescription `
        -DependsOn $serviceName
    Set-AgentServiceRecovery -Name $watchdogServiceName -PeerName $serviceName
}
else {
    Write-Warning "Agent.Watchdog.exe was not found in '$InstallDir'; the watchdog service was not registered."
}

if ($SkipStart) {
    Write-Host "Services registered but not started (-SkipStart). Start them with:"
    Write-Host "  Start-Service $serviceName"
    Write-Host "  Start-Service $watchdogServiceName"
    return
}

Write-Host "Starting service '$serviceName'..."
Start-Service -Name $serviceName

$service = Get-Service -Name $serviceName
try {
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
}
catch {
    Write-Warning "Service '$serviceName' did not reach Running (status: $((Get-Service -Name $serviceName).Status))."
    Write-Warning "Inspect the Application event log: Get-EventLog -LogName Application -Source $serviceName -Newest 20"
    throw
}

if (Get-Service -Name $watchdogServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Starting service '$watchdogServiceName'..."
    try {
        Start-Service -Name $watchdogServiceName -ErrorAction Stop
        $watchdog = Get-Service -Name $watchdogServiceName
        $watchdog.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    }
    catch {
        # The watchdog is a real service host, so a failed start is a genuine
        # problem rather than an expected outcome: the endpoint would run
        # without supervision.
        Write-Warning "Watchdog service '$watchdogServiceName' did not stay running: $($_.Exception.Message)"
        Write-Warning "Check the Application event log for source '$watchdogServiceName' and see deploy/windows/README.md section 7."
    }
}

Write-Host ''
Write-Host 'Hertex Agent installed successfully.'
Write-Host "  Service:   $serviceName ($((Get-Service -Name $serviceName).Status))"
Write-Host "  Watchdog:  $watchdogServiceName ($((Get-Service -Name $watchdogServiceName -ErrorAction SilentlyContinue).Status))"
Write-Host "  Binaries:  $InstallDir"
Write-Host "  Config:    $configPath"
Write-Host "  Event log: $eventLogName / $($eventLogSources -join ', ')"
Write-Host ''
Write-Host "Check status:   Get-Service $serviceName, $watchdogServiceName"
Write-Host "Read the log:   Get-EventLog -LogName Application -Source $serviceName -Newest 20"
Write-Host "Uninstall:      powershell -ExecutionPolicy Bypass -File `"$InstallDir\uninstall-agent.ps1`""
