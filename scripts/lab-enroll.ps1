<#
.SYNOPSIS
    Prints a one-line Hertex Agent install command for the local compose stack.

.DESCRIPTION
    Windows counterpart to scripts/lab-enroll.sh. Waits for the admin API,
    issues a single-use enrollment token, packs it into a join code and prints
    the exact command to run in the Windows VM.

.EXAMPLE
    .\scripts\lab-enroll.ps1 -HostIp 192.168.1.50

.EXAMPLE
    .\scripts\lab-enroll.ps1 -HostIp 192.168.1.50 -Server https://192.168.1.50:50051
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HostIp,
    [string]$AdminUrl = 'http://localhost:8080',
    [string]$Server = '',
    [int]$TtlSeconds = 900
)

$ErrorActionPreference = 'Stop'

if (-not $Server) { $Server = "http://$HostIp`:50051" }
$insecure = $Server.StartsWith('http://')

# Wait for the admin API.
$healthy = $false
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    try {
        Invoke-RestMethod -Uri "$AdminUrl/healthz" -TimeoutSec 2 | Out-Null
        $healthy = $true
        break
    } catch {
        Start-Sleep -Seconds 1
    }
}
if (-not $healthy) {
    throw "Admin API is not healthy at $AdminUrl - run 'docker compose up -d' first."
}

$jti = [guid]::NewGuid().ToString()
$body = @{ jti = $jti; ttl_seconds = $TtlSeconds } | ConvertTo-Json -Compress
$token = Invoke-RestMethod -Method Post -Uri "$AdminUrl/v1/admin/tokens" `
    -ContentType 'application/json' -Body $body

$payload = [ordered]@{
    o = [string]$token.org_id
    j = [string]$token.jti
    s = $Server
}
if ($token.expires_at) { $payload.e = [string]$token.expires_at }
if ($insecure) { $payload.i = $true }

$json = $payload | ConvertTo-Json -Compress
$base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
$code = 'HRTX1.' + $base64.Replace('+', '-').Replace('/', '_').TrimEnd('=')

Write-Host ''
Write-Host 'Hertex lab enrollment'
Write-Host "  admin API : $AdminUrl"
Write-Host "  server    : $Server"
Write-Host "  org       : $($token.org_id)"
Write-Host "  expires   : $($token.expires_at)"
Write-Host ''
Write-Host 'Run this as Administrator in the Windows VM (one line):'
Write-Host ''
$command = "HertexAgentSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SERVER=$Server /CODE=$code"
if ($insecure) { $command += ' /ALLOWINSECURE=1' }
Write-Host $command
Write-Host ''
Write-Host "The token is single-use and expires in $TtlSeconds seconds. Re-run for a new code."
