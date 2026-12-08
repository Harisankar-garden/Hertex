; Inno Setup 6 script for the Hertex Agent.
;
; Build the payload first (from the repository root, works on Linux/macOS/Windows):
;     make agent-publish
;
; Then compile this script on Windows with Inno Setup 6:
;     "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" deploy\windows\EndpointAgent.iss
;
; Output: dist\windows\HertexAgentSetup-<version>-win-x64.exe
;
; Silent install with enrollment details:
;     HertexAgentSetup-0.1.0-win-x64.exe /VERYSILENT /SUPPRESSMSGBOXES ^
;       /SERVER=192.168.1.50 /CODE=HRTX1.<base64url>
;
; Supported command-line parameters (all optional):
;     SERVER=host[:port]            control-plane address; https:// and :50051
;                                   are added when omitted
;     CODE=HRTX1.<base64url>        one-step join code from the console (carries
;                                   org, token, server and optional policy key)
;     CPADDRESS=https://host:port   control-plane gRPC endpoint (legacy)
;     ORGID=<uuid>                  organisation id (legacy)
;     JTI=<token>                   single-use enrollment token (legacy)
;     POLICYKEY=<pem-or-b64>        org Ed25519 policy-signing public key
;     KEYNAME=<name>                TPM key name (default: device-identity)
;     SERVERCA=<path>               PEM CA chain for the control plane
;     ALLOWINSECURE=1               skip TLS validation (dev only)
;     NOSTART=1                     register the services without starting them
;
; The installer registers two SCM services (HertexAgent and
; HertexAgentWatchdog), creates the Application event log sources,
; and adds a Start Menu shortcut to Agent.UI.exe. See deploy\windows\README.md
; for the Windows verification checklist.

#define AppName "Hertex Agent"
#define AppPublisher "Hertex"
#define AppExeName "Agent.Service.exe"

#ifndef AppVersion
  #define AppVersion GetEnv('AGENT_VERSION')
#endif
#if AppVersion == ""
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{B7C4E1F2-3A9D-4E6B-8C2F-5D1A7E9B0C43}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\Hertex Agent
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableWelcomePage=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist\windows
OutputBaseFilename=HertexAgentSetup-{#AppVersion}-win-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#AppExeName}
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; Flat payload produced by scripts/publish-windows.sh (or .ps1). All three
; processes share one directory because they are launched from {app}.
Source: "..\..\dist\windows\app\Agent.Service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\app\Agent.Watchdog.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\app\Agent.UI.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\app\appsettings.json"; DestDir: "{app}"; Flags: ignoreversion
; The integrity manifest pins the hashes of the shipped binaries. The watchdog
; compares the installed files against it and reports a mismatch.
Source: "..\..\dist\windows\app\agent-integrity.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\app\install-agent.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\app\uninstall-agent.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\windows\app\README.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
; The UI is a medium-integrity user process; do not launch it from this
; elevated installer. The shortcut starts the tray host in the user's session.
Name: "{group}\Hertex Agent"; Filename: "{app}\Agent.UI.exe"; Comment: "Hertex Agent status UI"
Name: "{group}\Uninstall Hertex Agent"; Filename: "{uninstallexe}"

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "{code:InstallParameters}"; \
  StatusMsg: "Registering and starting the Hertex Agent services..."; \
  Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\uninstall-agent.ps1"" -InstallDir ""{app}"" -KeepData"; \
  RunOnceId: "RemoveAgentService"; \
  Flags: runhidden waituntilterminated

[Code]
function ParamValue(const Name, Default: string): string;
begin
  Result := ExpandConstant('{param:' + Name + '|' + Default + '}');
end;

function InstallParameters(Param: string): string;
var
  Args: string;
  Value: string;
begin
  Args :=
    '-NoProfile -ExecutionPolicy Bypass' +
    ' -File "' + ExpandConstant('{app}\install-agent.ps1') + '"' +
    ' -SourceDir "' + ExpandConstant('{app}') + '"' +
    ' -InstallDir "' + ExpandConstant('{app}') + '"' +
    ' -ControlPlaneAddress "' + ParamValue('CPADDRESS', 'https://localhost:50051') + '"';

  Value := ParamValue('ORGID', '');
  if Value <> '' then
    Args := Args + ' -OrgId "' + Value + '"';

  Value := ParamValue('JTI', '');
  if Value <> '' then
    Args := Args + ' -Jti "' + Value + '"';

  Value := ParamValue('SERVER', '');
  if Value <> '' then
    Args := Args + ' -Server "' + Value + '"';

  Value := ParamValue('CODE', '');
  if Value <> '' then
    Args := Args + ' -Code "' + Value + '"';

  Value := ParamValue('POLICYKEY', '');
  if Value <> '' then
    Args := Args + ' -PolicyPublicKey "' + Value + '"';

  Value := ParamValue('KEYNAME', '');
  if Value <> '' then
    Args := Args + ' -KeyName "' + Value + '"';

  Value := ParamValue('SERVERCA', '');
  if Value <> '' then
    Args := Args + ' -ServerCaPath "' + Value + '"';

  if ParamValue('ALLOWINSECURE', '0') = '1' then
    Args := Args + ' -AllowInsecure';

  if ParamValue('NOSTART', '0') = '1' then
    Args := Args + ' -SkipStart';

  Result := Args;
end;
