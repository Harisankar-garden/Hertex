<#
.SYNOPSIS
    Stops and removes the Hertex Agent services.

.DESCRIPTION
    Stops and deletes the watchdog and main SCM registrations, removes the
    Application event log sources, and (unless -KeepData) removes the install
    directory. Use -KeepData to leave the directory (the Inno Setup uninstaller
    passes this flag and removes the files itself).

    Every step is idempotent: running this on a machine that was never
    installed, or twice in a row, is safe.

.EXAMPLE
    .\uninstall-agent.ps1

.EXAMPLE
    .\uninstall-agent.ps1 -KeepData
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Hertex Agent'),
    [switch]$KeepData
)

$ErrorActionPreference = 'Stop'

# Keep in sync with install-agent.ps1 and Agent.Service/Program.cs.
$serviceName = 'HertexAgent'
$watchdogServiceName = 'HertexAgentWatchdog'
$eventLogSources = @($serviceName, $watchdogServiceName)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run from an elevated PowerShell prompt (Run as administrator).'
}

function Stop-AgentService {
    param([Parameter(Mandatory)][string]$Name)

    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $service) {
        Write-Host "Service '$Name' is not registered."
        return
    }

    Write-Host "Stopping service '$Name'..."
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        try { $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) } catch { }
    }
}

function Remove-AgentService {
    param([Parameter(Mandatory)][string]$Name)

    if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) {
        Write-Host "Service '$Name' is not registered."
        return
    }

    Write-Host "Deleting service '$Name'..."
    & sc.exe delete $Name | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "sc.exe delete failed for '$Name' (exit $LASTEXITCODE); it may already be pending deletion."
    }
    Start-Sleep -Seconds 2
}

# Reverses every enforcement control the agent installed: the WFP sub-layer,
# the agent's WDAC policy and blocked/read-only removable devices. It runs after
# the services are stopped (so two processes are not fighting over the filter
# engine) and before the registrations are deleted (so the binary is still on
# disk). A teardown failure must not leave the services registered forever, so
# it is a warning rather than an error.
function Invoke-AgentCleanup {
    param([Parameter(Mandatory)][string]$ServiceExe)

    if (-not (Test-Path -LiteralPath $ServiceExe)) {
        Write-Host "Agent.Service.exe is not present; skipping enforcement teardown."
        return
    }

    Write-Host 'Reversing firewall, application-control and USB enforcement...'
    & $ServiceExe --cleanup
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Enforcement teardown reported exit code $LASTEXITCODE; some controls may need manual cleanup."
    }
}

function Remove-AgentEventLogSource {
    param([Parameter(Mandatory)][string]$Source)

    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($Source)) {
            Write-Host "Event log source '$Source' is not registered."
            return
        }

        # Remove-EventLog -Source also drops the source's entries; that is the
        # intended behaviour on uninstall.
        Remove-EventLog -Source $Source -ErrorAction Stop
        Write-Host "Removed event log source '$Source'."
    }
    catch {
        Write-Warning "Could not remove event log source '$Source': $($_.Exception.Message)"
    }
}

# Stop the watchdog first: it depends on the main service. Both are stopped
# before the teardown so it runs against a quiescent filter engine.
Stop-AgentService -Name $watchdogServiceName
Stop-AgentService -Name $serviceName

Invoke-AgentCleanup -ServiceExe (Join-Path $InstallDir 'Agent.Service.exe')

Remove-AgentService -Name $watchdogServiceName
Remove-AgentService -Name $serviceName

foreach ($source in $eventLogSources) {
    Remove-AgentEventLogSource -Source $source
}

if (-not $KeepData -and (Test-Path -LiteralPath $InstallDir)) {
    Write-Host "Removing '$InstallDir'..."
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

Write-Host 'Hertex Agent uninstalled.'
