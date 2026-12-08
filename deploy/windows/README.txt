Hertex Agent - standalone Windows installer payload
================================================================

Contents
--------
  Agent.Service.exe      Main Windows service (enrollment, policy stream)
  Agent.Watchdog.exe     Watchdog Windows service (SCM supervision)
  Agent.UI.exe           User-session tray host (Start Menu shortcut)
  appsettings.json       Service configuration
  agent-integrity.json   Pinned SHA-256/size of the three shipped binaries
  install-agent.ps1      Installer / upgrader
  uninstall-agent.ps1    Uninstaller

The installer registers two SCM services and two Application event log
sources:

  Service name:   HertexAgent
  Watchdog name:  HertexAgentWatchdog
  Event log:      Application (sources HertexAgent and
                  HertexAgentWatchdog)

NOTE: Agent.Watchdog.exe is a real Windows service that starts the main service
again when it is stopped. It also watches the agent heartbeat and the binary
hashes pinned in agent-integrity.json, and reports a tamper alert to the
Application event log when a shipped binary was replaced, removed, or changed
size. The pinned hashes are an integrity baseline, not a signature: they detect
corruption and post-install replacement, but they do not defend against an
attacker who can write to the install directory. Agent.UI.exe is a real tray
host: it shows a notification-area icon with the endpoint's protection state and
asks the service for it over a local named pipe; it starts from the Start Menu
shortcut only, because no per-user startup entry is registered yet. The main
service is unaffected. Both services and the UI need a final check on a
Windows VM.

Requirements
------------
  * Windows 10/11 or Windows Server 2019+ (x64)
  * No .NET runtime required - the executables are self-contained
  * Administrator rights (the agent runs as Windows services)

Install
-------
1. Extract this archive to a local folder.
2. Open PowerShell as Administrator in that folder.
3. Run:

     Set-ExecutionPolicy -Scope Process Bypass -Force
     .\install-agent.ps1 -Server 192.168.1.50 -Code HRTX1.eyJvIjoiMDAwMDAwMDAt...

   The join code comes from the console's Enroll device dialog (or
   `make lab-enroll`) and carries the organisation, token and server. The
   explicit form still works:

     .\install-agent.ps1 -ControlPlaneAddress https://cp.example.com:50051 `
                         -OrgId <organisation-uuid> `
                         -Jti <enrollment-token>

   Add -AllowInsecure only for a lab control plane that serves plaintext
   http:// gRPC. Add -SkipStart to register both services without starting
   them.

4. Verify:

     Get-Service HertexAgent, HertexAgentWatchdog
     Get-EventLog -LogName Application -Source HertexAgent -Newest 20
     Get-EventLog -LogName Application -Source HertexAgentWatchdog -Newest 20
     sc.exe qfailure HertexAgent
     sc.exe qfailure HertexAgentWatchdog

Silent install (setup .exe)
---------------------------
  HertexAgentSetup-0.1.0-win-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
    /SERVER=192.168.1.50 /CODE=HRTX1.eyJvIjoiMDAwMDAwMDAt...

  Flags: SERVER, CODE, CPADDRESS, ORGID, JTI, POLICYKEY, KEYNAME, SERVERCA,
         ALLOWINSECURE=1 (lab only), NOSTART=1 (register without starting)

Configuration
-------------
The installer writes appsettings.json next to Agent.Service.exe:

  {
    "Agent": {
      "ControlPlaneAddress": "https://cp.example.com:50051",
      "OrgId": "<uuid>",
      "Jti": "<token>",
      "KeyName": "device-identity",
      "AllowInsecure": false,
      "ServerCaPath": ""
    }
  }

Edit the file and restart the service to change settings. Environment
variables override the file:

  ENDPOINT_CP_ADDRESS, ENDPOINT_ORG_ID, ENDPOINT_JTI,
  ENDPOINT_KEY_NAME, ENDPOINT_SERVER_CA, ENDPOINT_ALLOW_INSECURE

Upgrade
-------
Run install-agent.ps1 again from a newer payload. It stops and replaces both
service registrations and keeps the same install directory.

Uninstall
---------
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\uninstall-agent.ps1

or use "Apps & features" if the agent was installed with the setup .exe.
Uninstall removes both services, both event log sources, and the install
directory.

Security notes
--------------
  * The enrollment token is single-use. If the service cannot enroll, issue a
    fresh token with the admin API and update appsettings.json.
  * This build uses the TPM simulator so it runs on machines without a TPM.
    A production build swaps in WindowsTpmProvider for hardware-backed,
    non-exportable device keys.
  * The setup .exe is not code-signed. Sign it with signtool.exe and your
    organisation certificate before distribution to avoid SmartScreen
    warnings.

Windows verification required
-----------------------------
This payload was assembled on Linux. Before shipping, verify on a Windows VM:
  * all three .exe files install into Program Files
  * both services register, start, and restart each other via SCM recovery
  * both event log sources appear in the Application log
  * replacing a pinned binary produces a BinaryModified watchdog alert
  * uninstall removes both services and both sources
See deploy/windows/README.md section 7 for the full checklist.
