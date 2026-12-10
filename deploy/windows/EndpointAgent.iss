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
;       /CODE=HRTX1.<base64url>
;
; Interactive install: double-click the installer and paste the HRTX1 join code
; into the "Connect to Hertex Server" page. A /CODE= parameter pre-fills and
; skips that page.
;
; Supported command-line parameters (all optional):
;     SERVER=host[:port]            control-plane address; https:// and :50051
;                                   are added when omitted
;     CODE=HRTX1.<base64url>        one-step join code from the console (carries
;                                   org, token, server, policy key and CA)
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
; Let Inno stop a running Agent.UI.exe before it replaces the binary. The two
; SCM services are stopped explicitly in PrepareToInstall below.
CloseApplications=yes
CloseApplicationsFilter=*.exe,*.dll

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
; Start the tray at sign-in for every user on the machine. The service already
; enforces policy; the tray only surfaces status.
Name: "{commonstartup}\Hertex Agent"; Filename: "{app}\Agent.UI.exe"
; Uninstall is exposed through Settings > Apps (and the uninstall script the
; installer runs); a Start Menu shortcut invites accidental removal on a
; managed endpoint, so it is deliberately not created.

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "{code:InstallParameters}"; \
  StatusMsg: "Registering and starting the Hertex Agent services..."; \
  Flags: runhidden waituntilterminated

[UninstallRun]
; Close the user-session tray first so it is not holding the binary. Then the
; script (which stops the two services) reverses the WFP/WDAC/USB enforcement
; and deletes the service registrations. The teardown lives in the script so
; the stop -> cleanup -> delete order is enforced in one place.
Filename: "{sys}\taskkill.exe"; Parameters: "/IM Agent.UI.exe /F"; \
  RunOnceId: "CloseTray"; Flags: runhidden waituntilterminated
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\uninstall-agent.ps1"" -InstallDir ""{app}"" -KeepData"; \
  RunOnceId: "RemoveAgentService"; \
  Flags: runhidden waituntilterminated

[Code]
var
  JoinCodePage: TInputQueryWizardPage;
  JoinCodeValue: string;

function ParamValue(const Name, Default: string): string;
begin
  Result := ExpandConstant('{param:' + Name + '|' + Default + '}');
end;

function JoinCodeFromCommandLine: string;
begin
  Result := Trim(ParamValue('CODE', ''));
end;

// Inno Setup has no built-in Base64 decoder, so this implements enough of
// RFC 4648 for the join code. The payload is ASCII-only JSON (ids, PEM blocks,
// hex digests), so decoding into a plain string is safe here; PowerShell still
// performs the authoritative UTF-8 decode when the agent is configured.
function Base64UrlDecode(const Value: string): string;
var
  Alphabet: string;
  Padded: string;
  Padding: Integer;
  Sum: LongInt;
  Index: Integer;
  I, J: Integer;
  ByteCount: Integer;
begin
  Result := '';
  Alphabet := 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  if Value = '' then Exit;

  // Reject characters outside the base64url alphabet before doing any work.
  for I := 1 to Length(Value) do
    if Pos(Copy(Value, I, 1), Alphabet) = 0 then
      RaiseException('Join code contains characters that are not base64url.');

  Padded := Value;
  Padding := (4 - (Length(Padded) mod 4)) mod 4;
  if Padding = 1 then
    RaiseException('Join code has an invalid length.');
  if Padding > 1 then
    // 'A' (index 0) contributes zero bits; the extra bytes are discarded below.
    Padded := Padded + StringOfChar(Chr(65), Padding);

  // A group of four characters encodes three bytes. Unpadded base64url can
  // carry a final group that represents only one or two bytes.
  ByteCount := (Length(Value) * 6) div 8;

  I := 1;
  while I <= Length(Padded) do
  begin
    Sum := 0;
    for J := 0 to 3 do
    begin
      Index := Pos(Copy(Padded, I + J, 1), Alphabet) - 1;
      Sum := Sum * 64 + Index;
    end;

    if Length(Result) < ByteCount then
      Result := Result + Chr((Sum div 65536) mod 256);
    if Length(Result) < ByteCount then
      Result := Result + Chr((Sum div 256) mod 256);
    if Length(Result) < ByteCount then
      Result := Result + Chr(Sum mod 256);
    I := I + 4;
  end;
end;

// Validates the join code before anything is written to Program Files.
// PowerShell does the authoritative decode; this catches an empty, truncated,
// mistyped or non-HRTX1 value so the wizard can show a clear message instead of
// failing halfway through the service registration.
function IsValidJoinCode(const Value: string): Boolean;
var
  Encoded: string;
  Json: string;
begin
  Result := False;
  if Pos('HRTX1.', Value) <> 1 then Exit;

  Encoded := Copy(Value, 7, Length(Value));
  if Encoded = '' then Exit;

  StringChangeEx(Encoded, '-', '+', True);
  StringChangeEx(Encoded, '_', '/', True);
  try
    Json := Base64UrlDecode(Encoded);
  except
    Exit;
  end;

  // The payload is JSON with short keys: o (org), j (token) and s (server).
  Result := (Pos('"o"', Json) > 0) and (Pos('"j"', Json) > 0) and
            (Pos('"s"', Json) > 0);
end;

procedure InitializeWizard;
begin
  JoinCodePage := CreateInputQueryPage(
    wpSelectDir,
    'Connect to Hertex Server',
    'Paste the join code from the Hertex console.',
    'The code starts with HRTX1. and carries the server address, the ' +
    'enrollment token, the policy-signing key and the server CA. Generate it ' +
    'in the console under Devices > Enroll new device.');
  JoinCodePage.Add('Paste Join Code (HRTX1...):', False);

  JoinCodeValue := JoinCodeFromCommandLine;
  if JoinCodeValue <> '' then
    JoinCodePage.Values[0] := JoinCodeValue;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  // A command-line /CODE already supplies everything the page would ask for.
  Result := (PageID = JoinCodePage.ID) and (JoinCodeFromCommandLine <> '');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID <> JoinCodePage.ID then Exit;

  JoinCodeValue := Trim(JoinCodePage.Values[0]);
  if JoinCodeValue = '' then
  begin
    MsgBox('Paste the join code generated by the Hertex console.', mbError, MB_OK);
    Result := False;
    Exit;
  end;
  if not IsValidJoinCode(JoinCodeValue) then
  begin
    MsgBox('That is not a valid Hertex join code. It must start with HRTX1. ' +
           'and be pasted as one line.', mbError, MB_OK);
    Result := False;
    Exit;
  end;
end;

// A /CODE= parameter skips the page, so validate it here before any file is
// written. PowerShell remains the authoritative decoder; this only rejects a
// malformed value early with a readable message.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Value: string;
  ResultCode: Integer;
begin
  Result := '';
  NeedsRestart := False;

  // An in-place upgrade overwrites binaries that the running services have
  // mapped. Stop them (watchdog first: it depends on the main service) and
  // close the tray before Inno copies any file. The reinstall recreates both
  // registrations.
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop HertexAgentWatchdog', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop HertexAgent', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM Agent.UI.exe /F', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);

  Value := JoinCodeValue;
  if Value = '' then
    Value := Trim(JoinCodePage.Values[0]);
  if Value = '' then
    Value := JoinCodeFromCommandLine;
  if (Value <> '') and (not IsValidJoinCode(Value)) then
    Result := 'The join code is not valid. It must start with HRTX1. and be one line.';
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

  // Prefer the value validated by the wizard, then the page's current value,
  // then the silent /CODE= parameter when the page did not run.
  Value := JoinCodeValue;
  if Value = '' then
    Value := Trim(JoinCodePage.Values[0]);
  if Value = '' then
    Value := JoinCodeFromCommandLine;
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
