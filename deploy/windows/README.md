# Windows packaging and installation

This directory produces a **standalone Windows x64 installer** for the endpoint
agent. The agent is self-contained: the target PC does not need the .NET
runtime, a developer toolchain, or network access to NuGet.

The payload contains three processes:

| Binary | Role | SCM service |
|---|---|---|
| `Agent.Service.exe` | Enrollment, policy stream, certificate renewal, enforcement. | `HertexAgent` |
| `Agent.Watchdog.exe` | Independent supervisor / tamper monitor. | `HertexAgentWatchdog` |
| `Agent.UI.exe` | Medium-integrity user status UI: a notification-area tray host that reports the endpoint's protection state over the agent's local named pipe (Start Menu shortcut). | none (user process) |

Two artifacts are supported:

| Artifact | Built with | Use |
|---|---|---|
| `HertexAgent-<ver>-win-x64.zip` | `make agent-publish` (any OS) | Portable payload; install with `install-agent.ps1`. |
| `HertexAgentSetup-<ver>-win-x64.exe` | Inno Setup 6 on Windows | One-click installer with Add/Remove Programs entry. |

Both use the same install logic (`install-agent.ps1`), so behaviour is
identical.

> **Not verified on Windows.** This packaging was written on Linux. The
> `.iss` and `.ps1` files have only been syntax-checked where possible (see
> §9). Run the checklist in §7 on a Windows VM before calling 7.1/7.2/7.4/7.5
> complete.

---

## 1. Publish the payload

From the repository root:

```sh
make agent-publish
# or: scripts/publish-windows.sh
# or (Windows): powershell -ExecutionPolicy Bypass -File scripts\publish-windows.ps1
```

This runs three `dotnet publish` calls with the `win-x64` publish profile:

```sh
dotnet publish endpoint-agent/Agent.Service/Agent.Service.csproj \
  -c Release -p:PublishProfile=win-x64 -o dist/windows/.publish/service
# ... Agent.Watchdog, Agent.UI
```

Each project has `Properties/PublishProfiles/win-x64.pubxml`, which sets:

| Property | Value | Why |
|---|---|---|
| `RuntimeIdentifier` | `win-x64` | Native Windows binary. |
| `SelfContained` | `true` | No .NET runtime prerequisite on the endpoint. |
| `PublishSingleFile` | `true` | One `.exe` per process, no loose DLLs. |
| `IncludeNativeLibrariesForSelfExtract` | `true` | Bundles SQLite/gRPC native libraries. |
| `EnableCompressionInSingleFile` | `true` | Smaller download (~40-60 MB). |
| `PublishTrimmed` | `false` | gRPC and BouncyCastle rely on reflection. |

Output (all three executables share one flat directory because they are
launched from `{app}`):

```
dist/windows/
  app/
    Agent.Service.exe
    Agent.Watchdog.exe
    Agent.UI.exe
    appsettings.json
    install-agent.ps1
    uninstall-agent.ps1
    README.txt
  HertexAgent-0.1.0-win-x64.zip
  HertexAgent-0.1.0-win-x64.zip.sha256
```

Override the version with `AGENT_VERSION=1.2.3 make agent-publish`.

## 2. Build the setup .exe (Windows only)

Inno Setup cannot run on Linux. On a Windows build machine:

1. Install [Inno Setup 6](https://jrsoftware.org/isdl.php).
2. Copy the repository (or at least `deploy/windows` and `dist/windows/app`).
3. Compile:

```bat
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" deploy\windows\EndpointAgent.iss
```

Output: `dist\windows\HertexAgentSetup-<version>-win-x64.exe`.

The script lists `Agent.Service.exe`, `Agent.Watchdog.exe`, and `Agent.UI.exe`
explicitly, so compilation fails if the publish step did not produce all
three.

Set `AGENT_VERSION` before compiling to stamp the installer version:

```bat
set AGENT_VERSION=1.2.3
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" deploy\windows\EndpointAgent.iss
```

## 3. Install on the endpoint

### Setup .exe (interactive)

Run `HertexAgentSetup-0.1.0-win-x64.exe` as Administrator. The wizard asks for
one thing — the `HRTX1.…` join code from the console — and installs to
`C:\Program Files\Hertex Agent`, registers both services, creates the
Application event log sources, adds a Start Menu shortcut to `Agent.UI.exe`,
and starts the main service (and, best-effort, the watchdog).

### Setup .exe (silent, for deployment tools)

The console's **Enroll device** dialog (or `make lab-enroll`) produces a
one-line command with a join code:

```bat
HertexAgentSetup-0.1.0-win-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CODE=HRTX1.eyJvIjoiMDAwMDAwMDAt...
```

The join code (`HRTX1.<base64url>`) carries the organisation, the token, the
control-plane address, the policy-signing public key and the control-plane CA
with its SHA-256 fingerprint, so no `/SERVER` is needed. A reusable fleet key
still uses the same single-line command on every PC; it is revocable from the
console. The join-code page is skipped when the parameter is present.

The older explicit parameters still work:

```bat
HertexAgentSetup-0.1.0-win-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
  /CPADDRESS=https://cp.example.com:50051 ^
  /ORGID=0f8fad5b-d9cb-469f-a165-70867728950e ^
  /JTI=4f2c9c1e-...
```

| Parameter | Default | Meaning |
|---|---|---|
| `SERVER` | empty | Control-plane address; scheme and `:50051` are inferred. Optional when `CODE` is used. |
| `CODE` | empty | Join code from the console (`HRTX1.<base64url>`); carries org, token, server, policy key and CA. |
| `CPADDRESS` | `https://localhost:50051` | Control-plane gRPC endpoint (legacy). |
| `ORGID` | empty | Organisation UUID (legacy). |
| `JTI` | empty | Enrollment token (legacy; reusable tokens must be issued through the API/console). |
| `POLICYKEY` | empty | Org Ed25519 policy-signing public key (PEM/hex/base64). |
| `KEYNAME` | `device-identity` | TPM key name. |
| `SERVERCA` | empty | PEM file with the control-plane CA chain. |
| `ALLOWINSECURE` | `0` | `1` skips TLS validation (lab only; implied by `http://`). |
| `NOSTART` | `0` | `1` registers both services without starting either. |

Without an org and token (either from `CODE` or `ORGID`/`JTI`) the service
starts, logs a configuration error to the Application event log, and exits with
code 78. Re-run the installer with a fresh code, or edit `appsettings.json` and
restart the service.

### Portable zip

```powershell
Expand-Archive HertexAgent-0.1.0-win-x64.zip -DestinationPath C:\Temp\agent
Set-Location C:\Temp\agent
Set-ExecutionPolicy -Scope Process Bypass -Force
.\install-agent.ps1 -Server 192.168.1.50 -Code HRTX1.eyJvIjoiMDAwMDAwMDAt...
# or the explicit form:
.\install-agent.ps1 -ControlPlaneAddress https://cp.example.com:50051 `
                    -OrgId <uuid> -Jti <token>
```

`install-agent.ps1` is idempotent: re-running it upgrades in place (stops both
services, replaces binaries and config, re-registers, starts).

### Watchdog behaviour

`Agent.Watchdog.exe` is a real Windows service host
(`Microsoft.Extensions.Hosting.WindowsServices` + `AddWindowsService`). Every
30 seconds it asks SCM for the state of `HertexAgent` and starts it
again if it is stopped or start-pending. This complements SCM recovery: the
watchdog survives a clean stop or an exhausted recovery window.

On top of supervision it watches three things and writes every problem to the
Application event log under the `HertexAgentWatchdog` source:

| Check | Cadence | What it means |
|---|---|---|
| Service liveness | 5 s | The supervised service process is gone. |
| Heartbeat freshness | 5 s | The service is alive but has stopped writing its heartbeat — it is wedged, not healthy. |
| Binary integrity | 5 min | A shipped binary no longer matches the hash the publisher pinned. |

The heartbeat is written by `Agent.Service` into
`C:\Program Files\Hertex Agent\agent-heartbeat.json` every 5
seconds, using an atomic write (a temporary file that is moved into place), so
the watchdog never reads half a heartbeat. A service that is alive but has
stopped writing it is a tamper signal in its own right: an attacker who
replaced the agent binary would also have stopped the heartbeat. The heartbeat
file is written by its own hosted service, so it starts with the host, before
enrollment — a service that hangs while enrolling shows up as a stale heartbeat
rather than as no heartbeat at all. If the heartbeat file is *deleted* while
the service is running, that is reported too (`HeartbeatMissing`): removing
the file must not be a way to silence the check.

### Binary integrity

The publisher pins the SHA-256 and the size of `Agent.Service.exe`,
`Agent.Watchdog.exe`, and `Agent.UI.exe` in
`C:\Program Files\Hertex Agent\agent-integrity.json`
(`scripts/publish-windows.sh` and `scripts/publish-windows.ps1` write it; the
signing script re-pins it after signing, because signing rewrites the
executables). `appsettings.json` is deliberately **not** pinned: it is meant
to be edited.

The watchdog compares each pinned file with the file on disk every 5 minutes
and reports:

| Finding | Meaning |
|---|---|
| `BinaryMissing` | The file is gone. |
| `BinarySizeMismatch` | The file has a different size than the manifest pins. |
| `BinaryModified` | The file hashes to a different value — it was replaced. |
| `BinaryUnreadable` | The file could not be read (locked or denied). Not proof of tampering: a legitimate update can hold an executable open for a moment. |
| `IntegrityCheckFailed` | The check itself failed (the disk is gone, for example). |

A finding is reported once, and again only after it has cleared, so a
persistent problem does not fill the event log with the same line every few
seconds. The same rule applies to the liveness and heartbeat alerts: a service
that stays down produces one alert, and a later outage produces another one.

`install-agent.ps1` verifies the payload against the same manifest **before**
it copies anything into Program Files, so a payload that was corrupted or
tampered with on the way to the machine is refused instead of being installed
with a bad baseline.

**What this does and does not prove.** The manifest is an integrity baseline,
not a signature: it detects corruption and post-install replacement. It cannot
defend against an attacker who can write to the install directory, because
such an attacker can replace the manifest as well. The cryptographic version —
per-file hashes inside the signed release manifest that the control plane
serves — is not implemented yet.

The Windows VM must confirm the service stays `Running`, that killing the main
service leads to a restart, and that replacing a pinned binary produces a
`BinaryModified` alert.

## 4. What the installer registers

| Item | Value |
|---|---|
| Main service name | `HertexAgent` |
| Main display name | `Hertex Agent` |
| Main binary | `C:\Program Files\Hertex Agent\Agent.Service.exe` |
| Main start type | Automatic |
| Main recovery | restart 5s, restart 15s, then run failure command (60s); reset after 24h |
| Watchdog service name | `HertexAgentWatchdog` |
| Watchdog display name | `Hertex Agent Watchdog` |
| Watchdog binary | `C:\Program Files\Hertex Agent\Agent.Watchdog.exe` |
| Watchdog start type | Automatic, depends on `HertexAgent` |
| Watchdog recovery | restart 5s, restart 15s, then run failure command (60s); reset after 24h |
| Event log sources | `HertexAgent`, `HertexAgentWatchdog` (Application) |
| Start Menu shortcut | `Hertex Agent` → `Agent.UI.exe` |
| Config | `C:\Program Files\Hertex Agent\appsettings.json` |
| Integrity manifest | `C:\Program Files\Hertex Agent\agent-integrity.json` |
| Heartbeat file | `C:\Program Files\Hertex Agent\agent-heartbeat.json` |
| SID type | unrestricted (both services) |

### Mutual restart

Both services get SCM recovery actions that restart **themselves**. In
addition, each service has a failure command (`sc failure ... command=`) that
runs after the third failure and starts **both** services (itself first, then
the peer), and `failureflag 1` makes a non-zero exit count as a failure. That
gives a best-effort mutual restart without a third helper process:

```
HertexAgent fails        -> restarts itself -> starts HertexAgentWatchdog
HertexAgentWatchdog fails -> restarts itself -> starts HertexAgent
```

The watchdog adds proactive supervision on top of SCM recovery: every 30
seconds it queries `HertexAgent` through `ServiceController` and asks
SCM to start it if it is stopped or start-pending. It also watches the
heartbeat and the pinned binary hashes (see "Binary integrity" above).

Both services run as `LocalSystem` (the default for `sc.exe create`), which the
production TPM/NCrypt and WFP adapters require.

The main process is a normal `Microsoft.Extensions.Hosting` host with
`AddWindowsService()`. In a console session (`Agent.Service.exe`) it runs
interactively; under SCM it uses the Windows service lifetime and writes to the
Application event log under `HertexAgent`.

## 5. Verify and troubleshoot

```powershell
Get-Service HertexAgent, HertexAgentWatchdog
sc.exe qc HertexAgent
sc.exe qc HertexAgentWatchdog
sc.exe qfailure HertexAgent
Get-EventLog -LogName Application -Source HertexAgent -Newest 20

# Inspect the wired components without configuring anything:
& "C:\Program Files\Hertex Agent\Agent.Service.exe" --describe
& "C:\Program Files\Hertex Agent\Agent.Watchdog.exe" --describe
& "C:\Program Files\Hertex Agent\Agent.UI.exe" --describe

# Run the service once in the foreground to see enrollment output:
& "C:\Program Files\Hertex Agent\Agent.Service.exe"
```

| Symptom | Cause / fix |
|---|---|
| Service stops immediately, event 7034 | Missing `OrgId`/`Jti` (exit 78). Re-run installer with `/ORGID` `/JTI`, or edit `appsettings.json`. |
| `Enrollment failed; retrying` | Wrong `CPADDRESS`, control plane down, expired token, or TLS trust failure. Check `ServerCaPath` / `AllowInsecure`. |
| Watchdog service stops with 1053 | The service host failed to start. Check `Agent.Watchdog.exe --describe` and the Application event log under `HertexAgentWatchdog`. |
| `sc.exe create` returns 1073 | Service already exists; run `uninstall-agent.ps1` first or use the installer (it replaces the registration). |
| SmartScreen blocks the setup | Expected for unsigned builds. Sign the release with `deploy\windows\sign-release.ps1` (see §10). |

## 6. Uninstall

```powershell
# Setup .exe install
"C:\Program Files\Hertex Agent\uninstall-agent.ps1"   # or Apps & features

# Portable install
.\uninstall-agent.ps1            # add -KeepData to keep the directory
```

The uninstaller stops the watchdog and the main service, runs
`Agent.Service.exe --cleanup` to reverse the enforcement controls the agent
installed (the WFP sub-layer, the agent's own WDAC policy, and blocked or
write-protected removable devices), deletes both SCM registrations, removes the
`HertexAgent` and `HertexAgentWatchdog` Application event log sources, and
removes the install directory. It is idempotent and safe to run twice.

The enforcement teardown is the important part: without it, uninstalling the
product would leave the machine with a dangling network deny or blocked USB
ports. The service binary must still be present when `--cleanup` runs, which is
why the script runs it between `sc stop` and `sc delete`.

### Upgrade in place

Re-running the setup `.exe` (or `install-agent.ps1`) over an existing install is
supported:

1. The payload is verified against `agent-integrity.json` **before** anything is
   changed; a bad payload leaves the working services running.
2. `PrepareToInstall` stops `HertexAgentWatchdog` and `HertexAgent` and closes
   the tray, so Inno can replace the mapped binaries.
3. `install-agent.ps1` removes the old registrations, copies the new payload and
   recreates both services.

## 7. Windows verification checklist (7.1 / 7.2 / 7.4 / 7.5)

Run these on a clean Windows 10/11 or Server 2019+ x64 VM. None of this can be
verified on Linux.

### 7.1 — UI and watchdog shipped

- [ ] `scripts/publish-windows.sh` (or `.ps1`) produces
      `dist/windows/app/Agent.Service.exe`, `Agent.Watchdog.exe`, and
      `Agent.UI.exe` in the same directory.
- [ ] `ISCC.exe deploy\windows\EndpointAgent.iss` compiles with no "source file
      not found" error.
- [ ] After install, all three `.exe` files exist in
      `C:\Program Files\Hertex Agent`.
- [ ] The Start Menu shows `Hertex Agent`, and it launches
      `Agent.UI.exe`: a notification-area icon appears next to the clock, with
      no console window. The tooltip shows the endpoint's protection state.
- [ ] The tray icon turns into a warning/error icon when the agent service is
      stopped (`Stop-Service HertexAgent`) and recovers by itself
      when the service is started again.
- [ ] The agent service listens on the user pipe: `Get-ChildItem
      \\.\pipe\ | Where-Object Name -Like 'endpoint_*'` shows
      `endpoint_user_endpointagent` and `endpoint_admin_endpointagent`.

### 7.2 — Watchdog service and mutual restart

- [ ] `Get-Service HertexAgentWatchdog` exists.
- [ ] `sc.exe qc HertexAgentWatchdog` shows
      `BINARY_PATH_NAME : "C:\Program Files\Hertex Agent\Agent.Watchdog.exe"`
      and `DEPENDENCIES : HertexAgent`.
- [ ] `sc.exe qfailure HertexAgent` and
      `sc.exe qfailure HertexAgentWatchdog` show the 5s/15s/60s
      actions and the peer-start failure command.
- [ ] Kill `Agent.Service.exe` from Task Manager; SCM restarts it (and the
      watchdog failure command starts the watchdog).
- [ ] Kill `Agent.Watchdog.exe`; SCM restarts it and the proactive loop keeps
      running.
- [ ] `-SkipStart` / `/NOSTART=1` registers both services without starting them.

### 7.3 — Binary integrity and tamper alerts

- [ ] `C:\Program Files\Hertex Agent\agent-integrity.json` exists and
      lists `Agent.Service.exe`, `Agent.Watchdog.exe`, and `Agent.UI.exe` with a
      SHA-256 and a size.
- [ ] The manifest matches the files on disk:
      ```powershell
      $m = Get-Content 'C:\Program Files\Hertex Agent\agent-integrity.json' -Raw | ConvertFrom-Json
      foreach ($e in $m.files) {
          (Get-FileHash -Algorithm SHA256 "C:\Program Files\Hertex Agent\$($e.file_name)").Hash.ToLowerInvariant() -eq $e.sha256
      }
      ```
      every line is `True`.
- [ ] `C:\Program Files\Hertex Agent\agent-heartbeat.json` exists and
      its `written_at_utc` advances every few seconds.
- [ ] Replace a pinned binary (keep a backup of the original):
      ```powershell
      Copy-Item 'C:\Program Files\Hertex Agent\Agent.Service.exe' "$env:TEMP\Agent.Service.exe.bak"
      Add-Content 'C:\Program Files\Hertex Agent\Agent.Service.exe' 'tampered'
      ```
      Within 5 minutes the Application event log under
      `HertexAgentWatchdog` shows a `BinaryModified` alert, and the
      alert is not repeated every check while the problem persists.
- [ ] Restore the original binary; the alert stops and the file is reported
      clean again.
- [ ] Deleting `agent-integrity.json` produces an `IntegrityCheckFailed`
      alert (a missing manifest is never treated as "everything is fine").
- [ ] Re-running `install-agent.ps1` over a payload whose binary does not match
      its manifest is refused with "The payload is corrupt".

### 7.4 — Code signing

- [ ] `deploy\windows\sign-release.ps1 -WhatIfMode` lists every artifact it
      intends to sign (`Agent.Service.exe`, `Agent.Watchdog.exe`,
      `Agent.UI.exe`, plus the setup `.exe` when `-InstallerPath` is given) and
      prints the `signtool` command lines without signing anything.
- [ ] The same script without `-WhatIfMode` signs every listed artifact and
      the summary table reports `Signed = Yes`, `Timestamp = Yes`, and
      `Verification = verified` for each row.
- [ ] `signtool verify /pa /v dist\windows\app\Agent.Service.exe` succeeds
      outside the script, and `Get-AuthenticodeSignature` reports
      `Status = Valid` with a `TimeStamperCertificate`.
- [ ] Re-running the signing script on already-signed artifacts succeeds
      (re-signing is allowed) and the artifacts still verify.
- [ ] The password never appears in the script output or in the CI log.

### 7.5 — Event Log sources

- [ ] Before install, neither source exists:
      `[System.Diagnostics.EventLog]::SourceExists('HertexAgent')`
      is `False`.
- [ ] After install, both sources exist and `Get-EventLog -LogName Application
      -Source HertexAgent` works.
- [ ] Re-running the installer does not error on an already-registered source.
- [ ] After uninstall, `SourceExists` is `False` for both sources.

### 7.6 — Identity, offline cache and ACLs

- [ ] The installer was built with `deploy\windows\build-installer.ps1`
      (publish + ISCC) and the `.sha256` beside the setup file matches it.
- [ ] The enrolled device's id in the console equals the certificate URI SAN
      `device:<id>`:
      ```powershell
      $cert = Get-ChildItem Cert:\LocalMachine\My |
          Where-Object { $_.Subject -like '*Hertex*' } | Select-Object -First 1
      $cert.Extensions | Where-Object Oid -like '*2.5.29.17*'
      ```
      The reported id is not an empty string and is stable across a restart.
- [ ] `%ProgramData%\HertexAgent` exists and its ACL grants only SYSTEM and
      Administrators (check with `icacls` on a non-English locale too).
      `appsettings.json` and the pinned CA in the install directory have the
      same restriction.
- [ ] `%ProgramData%\HertexAgent\cache\policy.cache`, `policy.meta` and the
      DPAPI-protected key file exist after the first policy applies.
- [ ] With the control plane stopped, restart the service: the cached policy is
      re-applied (the log says `Restored policy ... from the offline cache`)
      and the tray still reports the last policy rather than "no policy".
- [ ] `Agent.Service.exe --cleanup` unblocks every USB device the agent blocked,
      not only the current one.

### Cross-cutting

- [ ] Silent install with `/CPADDRESS`, `/ORGID`, `/JTI` enrolls successfully.
- [ ] Silent install with `/CODE=HRTX1...` enrolls successfully and skips the
      join-code page.
- [ ] Apps & features uninstall removes both services, both sources, and the
      install directory.
- [ ] Uninstall reverses enforcement: after uninstalling, `Get-NetFirewallRule`
      shows no agent WFP filters and a previously blocked USB device can be used
      again. `Agent.Service.exe --cleanup` exits 0 (or logs a warning that names
      the adapter).
- [ ] A second install over the top upgrades cleanly (no 1072/1073 errors, no
      "file in use" from a locked `Agent.Service.exe`).
- [ ] A corrupted payload (edit a byte in `agent-integrity.json`) is rejected by
      the installer **before** the existing services are stopped.

## 8. Current limitations

- **Watchdog is implemented but Windows-unverified.** `Agent.Watchdog` now has
  `Microsoft.Extensions.Hosting.WindowsServices` + `AddWindowsService` and a
  `ServiceController`-based supervision loop. The service name is
  `HertexAgentWatchdog`, matching the installer and Event Log source.
  It also watches the agent heartbeat and the pinned binary hashes and reports
  `BinaryModified` / `BinaryMissing` / `BinarySizeMismatch` / `BinaryUnreadable`
  / `IntegrityCheckFailed` alerts — all of that still needs a Windows VM to
  prove. ELAM/PPL and forwarding the alerts to the control plane are still
  outstanding.
- **The integrity manifest is a baseline, not a signature.** It detects
  corruption and post-install replacement of the shipped binaries. It cannot
  defend against an attacker who can write to the install directory, because
  such an attacker can replace the manifest as well. The cryptographic version
  — per-file hashes inside the signed release manifest that the control plane
  serves — is not implemented yet.
- **Tray start-up is machine-wide, not per-user.** The installer now creates a
  `{commonstartup}\Hertex Agent` shortcut, so the tray starts at sign-in for
  every user. It is a shortcut, not a scheduled task, so a user can still close
  it; the service keeps enforcing policy regardless.
- The service uses `SimulatedTpmProvider`; the hardware-backed
  `WindowsTpmProvider` is wired but not selected in this build. This is what
  makes the agent installable on PCs without a TPM.
- Certificate renewal logs a warning at 70% lifetime; obtaining a fresh
  enrollment token from the control plane is not automated.
- The agent checks the signed update manifest on startup and every six hours
  and logs whether a newer release is published; it does not download or
  replace binaries.
- The binaries are unsigned. `deploy\windows\sign-release.ps1` signs them
  (§10), but it has not been executed against a real certificate.

## 9. What was verified on Linux

- `bash -n scripts/publish-windows.sh` — shell syntax.
- Manual review of `EndpointAgent.iss` section balance (`[Setup]`, `[Files]`,
  `[Icons]`, `[Run]`, `[UninstallRun]`, `[Code]`).
- `deploy/windows/install-agent.ps1`, `deploy/windows/uninstall-agent.ps1` and
  `deploy/windows/sign-release.ps1` were parsed with
  `[System.Management.Automation.Language.Parser]::ParseFile` under
  `pwsh` 7.4.6 (installed as a .NET global tool on the build host) — no
  syntax errors in any of the three.
- The `sign-release.ps1` dry-run, success, and failure paths were exercised on
  Linux with a stubbed `signtool` and a stubbed certificate. It has **not**
  been run against a real `signtool.exe`, a real certificate, or a real
  timestamp service.
- `scripts/publish-windows.sh --repack` was run on Linux against a fixture
  payload: it rebuilds the `.zip` and the `.sha256` from the payload directory
  without invoking `dotnet`, and it fails with a clear error when the payload
  directory is missing.
- `make agent-publish` produced `dist/windows/app/agent-integrity.json`; its
  hashes and sizes were checked against the published binaries, and the
  manifest was loaded by the agent's own reader in the .NET test suite.
- The two new PowerShell functions were exercised on Linux against a fixture
  payload (the function bodies were extracted with the PowerShell parser, so
  the script's own Windows guard was not bypassed):
  `Test-PayloadIntegrity` accepts a payload that matches and refuses both a
  tampered and an incomplete one; `Update-IntegrityManifest` re-pins the
  hashes after a simulated signing pass and fails when a pinned file is
  missing.
- Inno Setup compilation and all runtime service/event-log behaviour require a
  Windows VM (§7).

## 10. Sign the release (7.4)

`deploy/windows/sign-release.ps1` signs the published payload and the built
installer with `signtool.exe`, then verifies every artifact it signed.

> **Requires Windows verification.** This script was written and parsed on
> Linux. It has **not** been executed on this repository's Linux CI against a
> real `signtool.exe`, a real code-signing certificate, or a real RFC 3161
> timestamp service, because none of those exist on the build host. A Windows
> release machine must run the checklist in §7.4 before a signed artifact is
> published.

### Prerequisites

| Requirement | Notes |
|---|---|
| Windows 10/11 or Server 2019+ x64 | `signtool.exe` ships only with the Windows SDK. The script refuses to run on Linux/macOS. |
| Windows SDK (or Visual Studio build tools) | Provides `signtool.exe` under `%ProgramFiles(x86)%\Windows Kits\10\bin\<version>\x64\`. The script auto-detects the newest kit and falls back to `PATH`; `-SignToolPath` overrides both. |
| Code-signing certificate | A public CA (or internal CA) certificate whose EKU includes **Code Signing** (`1.3.6.1.5.5.7.3.3`). A certificate without that EKU cannot sign binaries. |
| Key storage | Either an Azure Key Vault / cloud HSM or a physical HSM-backed key (the private key never leaves the device), or a PFX file for development only. |
| PFX export (dev only) | Export the PFX with its private key and keep it out of the repository. The password is supplied via `-CertificatePassword` or the `ESP_SIGNING_PFX_PASSWORD` environment variable; it is never echoed, logged, or written to disk. |
| Network access to a timestamp service | The default is `http://timestamp.digicert.com`. The TSA must implement RFC 3161. |
| Administrator rights | Required when the certificate lives in `Cert:\LocalMachine\My` (the script then adds `/sm` to `signtool`). |

`signtool verify /pa` applies the default Authenticode verification policy, so
the signing certificate's chain must be trusted by the machine that runs the
verification. A publicly trusted code-signing certificate satisfies this
out of the box. A self-signed development PFX does not: import the matching
development root into `Cert:\LocalMachine\Root` on the signing machine
(`Import-Certificate -FilePath dev-root.cer -CertStoreLocation Cert:\LocalMachine\Root`),
otherwise `signtool verify /pa` fails with an untrusted-root error and the
script correctly reports the artifact as failed.

### Usage

```powershell
# Development: a PFX in the repository's release folder.
$env:ESP_SIGNING_PFX_PASSWORD = '<pfx password>'
powershell -ExecutionPolicy Bypass -File deploy\windows\sign-release.ps1 `
    -PayloadPath dist\windows\app `
    -InstallerPath dist\windows\HertexAgentSetup-0.1.0-win-x64.exe `
    -CertificatePath C:\certs\release.pfx

# Production: the certificate is already installed in the user's certificate
# store (or in an HSM-backed store), so only the thumbprint is needed.
powershell -ExecutionPolicy Bypass -File deploy\windows\sign-release.ps1 `
    -PayloadPath dist\windows\app `
    -InstallerPath dist\windows\HertexAgentSetup-0.1.0-win-x64.exe `
    -CertificateThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

### Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-PayloadPath` | `dist/windows/app` | Directory holding the published payload. Every matching file below it is signed. |
| `-InstallerPath` | *(none)* | Optional path to the built setup `.exe`/`.msi`. It is signed after the payload files. |
| `-CertificatePath` | *(none)* | PFX/PKCS#12 file holding the code-signing certificate and its private key. |
| `-CertificatePassword` | *(none)* | Password for `-CertificatePath`. Falls back to `ESP_SIGNING_PFX_PASSWORD`. Never printed. |
| `-CertificateThumbprint` | *(none)* | Alternative to `-CertificatePath`: the 40-character SHA-1 thumbprint of a certificate already in `Cert:\CurrentUser\My` or `Cert:\LocalMachine\My`. Spaces are allowed. |
| `-TimestampUrl` | `http://timestamp.digicert.com` | RFC 3161 timestamp service. `/tr` points at it, `/td SHA256` sets the timestamp digest. |
| `-SignToolPath` | *(auto-detected)* | Full path to `signtool.exe`. When omitted the newest Windows SDK copy is used, then `PATH`. |
| `-Include` | `*.exe`, `*.dll`, `*.msi` | Wildcard patterns of payload files to sign. |
| `-Exclude` | *(none)* | Wildcard patterns of payload files to skip. `-Exclude` wins over `-Include`. |
| `-WhatIfMode` | off | Dry run. Prints the plan and the `signtool` command lines without executing them. |
| `-AllowPasswordPrompt` | off | Allow `signtool.exe` to prompt for the PFX password on the console. Without it, a missing password is an error, because an unattended run would hang on the prompt instead of failing. |

Exactly one of `-CertificatePath` and `-CertificateThumbprint` must be given;
supplying both, or neither, is an error.

### Dry run (`-WhatIfMode`)

`-WhatIfMode` resolves the tool path, builds the artifact list, and prints
every `signtool` command line it would run — but executes nothing and modifies
no file. Use it to confirm the artifact list and the certificate selection
before a real signing run:

```powershell
powershell -ExecutionPolicy Bypass -File deploy\windows\sign-release.ps1 `
    -PayloadPath dist\windows\app `
    -CertificatePath C:\certs\release.pfx `
    -WhatIfMode
```

The PFX password is replaced with `***` in the printed command lines.

### What the script does

1. Validates the platform, the payload directory, the installer path, the
   certificate selection, and the `signtool.exe` path (with a clear error when
   `signtool.exe` is missing).
2. Collects every payload file matching `-Include` and not matching
   `-Exclude`, then appends `-InstallerPath` if it is not already in the
   payload.
3. Signs each artifact with:

   ```bat
   signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /v /f <pfx> /p <password> <file>
   signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /v /sha1 <thumbprint> <file>
   ```

   `/fd SHA256` is the SHA-256 file digest, `/tr` is the RFC 3161 timestamp
   server, and `/td SHA256` is the SHA-256 timestamp digest.
4. Verifies each artifact with `signtool verify /pa /v <file>` and reads the
   signature with `Get-AuthenticodeSignature` to confirm that a signature and
   an RFC 3161 timestamp are present.
5. Prints a summary table and fails the script if any artifact is left
   unsigned or fails verification:

   | Column | Meaning |
   |---|---|
   | Artifact | Path relative to the payload root (or `installer: <file>`). |
   | Signed | `Yes` when an Authenticode signature is present. |
   | Timestamp | `Yes` when an RFC 3161 timestamp is present. |
   | Verification | `verified`, or `FAILED (exit <code>)`. |

The script is idempotent: re-running it re-signs the artifacts (re-signing an
already-signed file is allowed, `signtool` replaces the existing signature)
and the artifacts still verify. It never deletes or rewrites anything in the
payload other than the signature.

### CI integration

Run the signing step on a Windows release agent, after `agent-publish` and
after the Inno Setup build, and before publishing the artifacts:

```yaml
- name: Sign the release (Windows)
  shell: pwsh
  run: |
    ./deploy/windows/sign-release.ps1 `
      -PayloadPath dist/windows/app `
      -InstallerPath (Get-ChildItem dist/windows -Filter 'HertexAgentSetup-*.exe' | Select-Object -First 1).FullName `
      -CertificatePath $env:ESP_SIGNING_PFX_PATH

- name: Re-pack the signed payload (any OS)
  run: scripts/publish-windows.sh --repack
```

Notes:

- The signing step must run on a Windows runner; `signtool.exe` is not
  available on Linux or macOS runners.
- The certificate is provisioned to the runner out of band (PFX from a secret
  store, or `Import-PfxCertificate` into `Cert:\CurrentUser\My` followed by
  `-CertificateThumbprint`). Do not commit the PFX or the password.
- The script exits non-zero when any artifact fails to sign or verify, so a
  failed signing step fails the pipeline and nothing is published.
- Because the timestamp is applied at signing time, the published artifact
  stays verifiable after the certificate expires.
- **Order matters.** `scripts/publish-windows.sh` creates the `.zip` archive
  while it publishes, so the archive it produces contains the *unsigned*
  binaries. Sign first, then run `scripts/publish-windows.sh --repack`, which
  rebuilds the archive and its `.sha256` from the payload directory without
  publishing anything again. Publishing the archive that was built before the
  signing step would ship unsigned binaries.
- The PFX password must reach the script through `ESP_SIGNING_PFX_PASSWORD`
  (or `-CertificatePassword`). Do not pass `-AllowPasswordPrompt` in CI: an
  unattended run would block on the prompt instead of failing.
