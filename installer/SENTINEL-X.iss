; SENTINEL X Agent installer (Inno Setup 6/7)
;
; Installs the Windows Agent, optionally registers it as the legitimate
; "Sentinel-X Agent" Windows Service (service key SentinelXAgent), offers an
; explicit opt-in for automatic start at boot, and writes DPAPI-protected
; configuration. No stealth, no hidden persistence, no Defender/AV tampering.
;
; Config locations:
;   Service (SYSTEM): %ProgramData%\SentinelX\agent.json  - machine-scope DPAPI
;   Interactive user: %LOCALAPPDATA%\SentinelX\agent.json - user-scope DPAPI
; Existing configuration is preserved on upgrade unless the operator chooses
; to replace it.

#define MyAppName "SENTINEL X Agent"
#define MyAppVersion "1.1.0"
#define MyAppPublisher "SENTINEL X"
#define MyAppExeName "SentinelXAgent.exe"
#define ServiceKey "SentinelXAgent"
#define ServiceDisplayName "Sentinel-X Agent"

[Setup]
AppId={{D767EF6B-4D94-4925-9512-6E18C50A1741}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
SetupIconFile=assets\sentinel_x.ico
DefaultDirName={autopf}\SENTINEL X
DefaultGroupName=SENTINEL X
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=SENTINEL-X-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
VersionInfoVersion=1.1.0.0
VersionInfoProductName=SENTINEL X Agent
VersionInfoCompany=SENTINEL X
VersionInfoDescription=SENTINEL X Windows Agent installer

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "installservice"; Description: "Install {#ServiceDisplayName} as a Windows Service (visible in Services and Task Manager)"; GroupDescription: "Windows Service:"
Name: "autostart"; Description: "Start the service automatically at Windows boot (recommended for continuous protection)"; GroupDescription: "Windows Service:"; Flags: unchecked
Name: "startservice"; Description: "Start the service now after installation"; GroupDescription: "Windows Service:"
Name: "launchtray"; Description: "Launch the interactive Agent window now"; GroupDescription: "After installation:"; Flags: unchecked

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\SENTINEL X\SENTINEL X Agent"; Filename: "{app}\{#MyAppExeName}"; Parameters: "run"; Comment: "Interactive Sentinel-X Agent status window (per-user config)"
Name: "{autodesktop}\SENTINEL X Agent"; Filename: "{app}\{#MyAppExeName}"; Parameters: "run"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "run"; Description: "Launch SENTINEL X Agent now"; Flags: postinstall nowait skipifsilent unchecked; Tasks: launchtray

[UninstallDelete]
; Configuration lives outside {app} and is removed only with explicit consent.

[Code]
var
  BackendPage: TInputQueryWizardPage;
  SharePage: TInputDirWizardPage;
  UserConfigPath: String;
  ServiceConfigPath: String;
  SharePath: String;
  KeepExistingConfig: Boolean;
  ReplaceExistingConfig: Boolean;
  ExistingConfigChecked: Boolean;
  RemoveConfigOnUninstall: Boolean;
  RemoveServiceOnUninstall: Boolean;

function Quote(const Value: String): String;
begin
  Result := '"' + Value + '"';
end;

function JsonEscape(const Value: String): String;
var
  I: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(Value) do begin
    Ch := Value[I];
    case Ch of
      '\': Result := Result + '\\';
      '"': Result := Result + '\"';
    else
      Result := Result + Ch;
    end;
  end;
end;

function StartsWith(const Value, Prefix: String): Boolean;
begin
  Result := (Length(Value) >= Length(Prefix)) and
    (CompareText(Copy(Value, 1, Length(Prefix)), Prefix) = 0);
end;

function IsAgentKeyValid(const Value: String): Boolean;
var
  I: Integer;
  Ch: Char;
begin
  Result := False;
  if (Length(Value) < 33) or (Copy(Value, 1, 4) <> 'sxk_') or (Value[17] <> '_') then exit;
  for I := 5 to 16 do
    if Pos(Value[I], '0123456789abcdef') = 0 then exit;
  for I := 18 to Length(Value) do begin
    Ch := Value[I];
    if not (((Ch >= 'a') and (Ch <= 'z')) or ((Ch >= 'A') and (Ch <= 'Z')) or
      ((Ch >= '0') and (Ch <= '9')) or (Ch = '_') or (Ch = '-')) then exit;
  end;
  Result := True;
end;

function IsBackendUrlValid(const Value: String): Boolean;
var
  Rest, Authority, PortText, HostName: String;
  SchemeLength, SlashPos, ColonPos, CloseBracket, PortNumber, I: Integer;
begin
  Result := False;
  if StartsWith(Value, 'https://') then SchemeLength := 8
  else if StartsWith(Value, 'wss://') then SchemeLength := 6
  else exit;
  Rest := Copy(Value, SchemeLength + 1, Length(Value));
  if Rest = '' then exit;
  for I := 1 to Length(Rest) do
    if (Ord(Rest[I]) <= 32) or (Ord(Rest[I]) > 126) or (Rest[I] = '"') or
       (Rest[I] = '@') or (Rest[I] = '?') or (Rest[I] = '#') then exit;
  SlashPos := Pos('/', Rest);
  if SlashPos > 0 then Authority := Copy(Rest, 1, SlashPos - 1) else Authority := Rest;
  if Authority = '' then exit;

  PortText := '';
  if Authority[1] = '[' then begin
    CloseBracket := Pos(']', Authority);
    if CloseBracket < 3 then exit;
    HostName := Copy(Authority, 2, CloseBracket - 2);
    for I := 1 to Length(HostName) do
      if not (((HostName[I] >= '0') and (HostName[I] <= '9')) or
        ((LowerCase(HostName[I]) >= 'a') and (LowerCase(HostName[I]) <= 'f')) or
        (HostName[I] = ':') or (HostName[I] = '.')) then exit;
    if CloseBracket < Length(Authority) then begin
      if Authority[CloseBracket + 1] <> ':' then exit;
      PortText := Copy(Authority, CloseBracket + 2, Length(Authority));
      if PortText = '' then exit;
    end;
  end else begin
    ColonPos := Pos(':', Authority);
    if (ColonPos > 0) and (Pos(':', Copy(Authority, ColonPos + 1, Length(Authority))) > 0) then exit;
    if ColonPos > 0 then begin
      PortText := Copy(Authority, ColonPos + 1, Length(Authority));
      Authority := Copy(Authority, 1, ColonPos - 1);
      if PortText = '' then exit;
    end;
    if Authority = '' then exit;
    HostName := Authority;
    for I := 1 to Length(HostName) do
      if not (((HostName[I] >= 'a') and (HostName[I] <= 'z')) or
        ((HostName[I] >= 'A') and (HostName[I] <= 'Z')) or
        ((HostName[I] >= '0') and (HostName[I] <= '9')) or
        (HostName[I] = '.') or (HostName[I] = '-')) then exit;
  end;

  if PortText <> '' then begin
    for I := 1 to Length(PortText) do
      if (PortText[I] < '0') or (PortText[I] > '9') then exit;
    PortNumber := StrToIntDef(PortText, 0);
    if (PortNumber < 1) or (PortNumber > 65535) then exit;
  end;
  Result := True;
end;

function UsesServiceConfig(): Boolean;
begin
  Result := WizardIsTaskSelected('installservice');
end;

function ApplyUserAcl(const TargetPath: String): Boolean;
var
  ExitCode: Integer;
  Params, Principal: String;
begin
  Principal := Trim(GetEnv('USERDOMAIN'));
  if Principal <> '' then Principal := Principal + '\';
  Principal := Principal + Trim(GetEnv('USERNAME'));
  Params := Quote(TargetPath) + ' /inheritance:r /grant:r "' + Principal + ':(OI)(CI)F"' +
    ' "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"';
  Result := Exec(ExpandConstant('{sys}\icacls.exe'), Params, '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function ApplyMachineAcl(const TargetPath: String): Boolean;
var
  ExitCode: Integer;
  Params: String;
begin
  Params := Quote(TargetPath) + ' /inheritance:r' +
    ' /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"';
  Result := Exec(ExpandConstant('{sys}\icacls.exe'), Params, '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function BuildConfigJson(const BackendUrl, ApiKey, RootPath: String;
  MachineScope: Boolean): String;
var
  ScopeText, GuiText: String;
begin
  if MachineScope then begin
    ScopeText := 'machine';
    GuiText := 'false';
  end else begin
    ScopeText := 'user';
    GuiText := 'true';
  end;
  Result := '{' + #13#10 +
    '  "server_url": "' + JsonEscape(BackendUrl) + '",' + #13#10 +
    '  "api_key": "' + JsonEscape(ApiKey) + '",' + #13#10 +
    '  "file_roots": ["' + JsonEscape(RootPath) + '"],' + #13#10 +
    '  "allow_insecure_ws": false,' + #13#10 +
    '  "consent_mode": "prompt",' + #13#10 +
    '  "gui": ' + GuiText + ',' + #13#10 +
    '  "key_scope": "' + ScopeText + '"' + #13#10 + '}' + #13#10;
end;

procedure WriteProtectedConfig(const TargetPath, BackendUrl, ApiKey, RootPath: String;
  MachineScope: Boolean);
var
  Dir, TempPath, Params, ConfigJson: String;
  ExitCode: Integer;
begin
  Dir := ExtractFileDir(TargetPath);
  if not ForceDirectories(Dir) then
    RaiseException('Could not create configuration directory: ' + Dir);

  if MachineScope then begin
    if not ApplyMachineAcl(Dir) then
      RaiseException('Could not protect the service configuration directory with Windows ACLs.');
  end else begin
    if not ApplyUserAcl(Dir) then
      RaiseException('Could not protect the user configuration directory with Windows ACLs.');
  end;

  ConfigJson := BuildConfigJson(BackendUrl, ApiKey, RootPath, MachineScope);
  TempPath := TargetPath + '.new';
  if FileExists(TempPath) then DeleteFile(TempPath);
  if not SaveStringToFile(TempPath, Utf8Encode(ConfigJson), False) then
    RaiseException('Could not write the Agent configuration.');

  Params := 'protect-config --config ' + Quote(TempPath);
  if MachineScope then Params := Params + ' --machine';
  if not Exec(ExpandConstant('{app}\{#MyAppExeName}'), Params, '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then begin
    DeleteFile(TempPath);
    RaiseException('Could not protect the Agent key with Windows DPAPI. No credential file was kept.');
  end;

  if MachineScope then begin
    if not ApplyMachineAcl(Dir) then begin
      DeleteFile(TempPath);
      RaiseException('Could not finalize service configuration directory ACLs.');
    end;
  end;

  if FileExists(TargetPath) and not DeleteFile(TargetPath) then begin
    DeleteFile(TempPath);
    RaiseException('Could not replace the existing Agent configuration: ' + TargetPath);
  end;
  if not RenameFile(TempPath, TargetPath) then begin
    DeleteFile(TempPath);
    RaiseException('Could not activate the protected Agent configuration.');
  end;
end;

procedure InitializeWizard;
begin
  UserConfigPath := ExpandConstant('{localappdata}\SentinelX\agent.json');
  ServiceConfigPath := ExpandConstant('{commonappdata}\SentinelX\agent.json');
  KeepExistingConfig := False;
  ReplaceExistingConfig := False;
  ExistingConfigChecked := False;
  RemoveConfigOnUninstall := False;
  RemoveServiceOnUninstall := False;

  BackendPage := CreateInputQueryPage(wpSelectTasks,
    'Backend connection', 'Connect this Agent to SENTINEL X',
    'Enter the secure HTTPS/WSS backend URL and the one-time Agent key created in the dashboard. The installer derives /ws/agent automatically. TLS certificate verification always stays enabled.');
  BackendPage.Add('Backend base URL (https:// or wss://):', False);
  BackendPage.Add('One-time Agent key (sxk_...):', True);
  BackendPage.Values[0] := 'https://';

  SharePage := CreateInputDirPage(BackendPage.ID,
    'File access folder', 'Restrict Agent file operations',
    'Choose a dedicated folder for consented remote file operations. The Agent can only access files inside this folder, and every remote session still requires on-host consent.',
    False, 'SentinelXShare');
  SharePage.Add('Dedicated file sharing folder:');
  SharePage.Values[0] := ExpandConstant('{userprofile}\SentinelXShare');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  BackendUrl, ApiKey, RootPath: String;
  RelevantConfig: String;
begin
  Result := True;
  if CurPageID = BackendPage.ID then begin
    if UsesServiceConfig() then RelevantConfig := ServiceConfigPath else RelevantConfig := UserConfigPath;
    if FileExists(RelevantConfig) and not ExistingConfigChecked and not KeepExistingConfig and not ReplaceExistingConfig then begin
      ExistingConfigChecked := True;
      if MsgBox('An existing Agent configuration was found at:' + #13#10 + RelevantConfig + #13#10#13#10 +
        'Keep the existing backend URL and key? Choose No to replace it with the values entered here.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON1) = IDYES then begin
        KeepExistingConfig := True;
        exit;
      end else
        ReplaceExistingConfig := True;
    end;
    if KeepExistingConfig then exit;

    BackendUrl := Trim(BackendPage.Values[0]);
    ApiKey := Trim(BackendPage.Values[1]);
    if not IsBackendUrlValid(BackendUrl) then begin
      MsgBox('Enter a valid https:// or wss:// URL with a host and an optional valid port. Credentials, query parameters and fragments are not allowed.',
        mbError, MB_OK);
      Result := False;
      exit;
    end;
    if not IsAgentKeyValid(ApiKey) then begin
      MsgBox('Enter the one-time Agent key generated by the backend (sxk_<12 hex>_<token>).', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end else if CurPageID = SharePage.ID then begin
    RootPath := Trim(SharePage.Values[0]);
    if RootPath = '' then begin
      MsgBox('Choose a dedicated folder for consented file operations.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    if (Pos('"', RootPath) > 0) or (Pos(#13, RootPath) > 0) or (Pos(#10, RootPath) > 0) or
       (Pos('..\', RootPath) > 0) then begin
      MsgBox('The sharing folder path contains unsupported characters.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    SharePath := RemoveBackslashUnlessRoot(RootPath);
    if not ForceDirectories(SharePath) then begin
      MsgBox('Could not create the selected file sharing folder.', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end;
end;

function ServiceExists(): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query {#ServiceKey}', '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function ServiceIsRunning(): Boolean;
var
  ExitCode: Integer;
begin
  // Use Get-Service rather than parsing sc.exe text, which is localized.
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "if ((Get-Service -Name ''{#ServiceKey}'' -ErrorAction SilentlyContinue).Status -eq ''Running'') { exit 0 } else { exit 1 }"',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

procedure StopAgentService();
var
  I, ExitCode: Integer;
begin
  if not ServiceExists() then exit;
  if not ServiceIsRunning() then exit;
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceKey}', '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
  for I := 1 to 30 do begin
    if not ServiceIsRunning() then exit;
    Sleep(1000);
  end;
end;

function InstallOrUpdateService(const StartKind: String): Boolean;
var
  AppPath, QuotedBin, StartArgs, Params: String;
  ExitCode: Integer;
begin
  AppPath := ExpandConstant('{app}\{#MyAppExeName}');
  QuotedBin := '\"' + AppPath + '\" service --config \"' + ServiceConfigPath + '\"';
  if StartKind = 'auto' then StartArgs := 'auto' else StartArgs := 'demand';

  if ServiceExists() then begin
    StopAgentService();
    Params := 'config {#ServiceKey} binPath= "' + QuotedBin + '" start= ' + StartArgs +
      ' DisplayName= "{#ServiceDisplayName}"';
    Result := Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE,
      ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
  end else begin
    Params := 'create {#ServiceKey} binPath= "' + QuotedBin + '" start= ' + StartArgs +
      ' DisplayName= "{#ServiceDisplayName}"';
    Result := Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE,
      ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
  end;
  if not Result then exit;

  Exec(ExpandConstant('{sys}\sc.exe'),
    'description {#ServiceKey} "SENTINEL X Cybersecurity Monitoring & Defense Platform - Windows Agent (legitimate background service, visible in Services and Task Manager)"',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
  Exec(ExpandConstant('{sys}\sc.exe'),
    'failure {#ServiceKey} reset= 86400 actions= restart/5000/restart/15000/restart/60000',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'failureflag {#ServiceKey} 1', '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode);
end;

function StartAgentService(): Boolean;
var
  I, ExitCode: Integer;
begin
  Result := ServiceIsRunning();
  if Result then exit;
  Exec(ExpandConstant('{sys}\sc.exe'), 'start {#ServiceKey}', '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode);
  for I := 1 to 30 do begin
    Sleep(500);
    if ServiceIsRunning() then begin
      Result := True;
      exit;
    end;
  end;
  Result := False;
end;

procedure RemoveAgentService();
var
  ExitCode: Integer;
begin
  if not ServiceExists() then exit;
  StopAgentService();
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#ServiceKey}', '', SW_HIDE,
    ewWaitUntilTerminated, ExitCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  // Stop an existing service so its executable and configuration can be updated
  // during an upgrade. The service is re-registered after files are copied.
  if ServiceExists() then
    StopAgentService();
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  BackendUrl, ApiKey, StartKind: String;
begin
  if CurStep = ssPostInstall then begin
    BackendUrl := Trim(BackendPage.Values[0]);
    ApiKey := Trim(BackendPage.Values[1]);

    if not KeepExistingConfig then begin
      // Per-user interactive configuration (used by the visible Agent window).
      WriteProtectedConfig(UserConfigPath, BackendUrl, ApiKey, SharePath, False);
      if UsesServiceConfig() then
        // Machine-scope service configuration under ProgramData for SYSTEM.
        WriteProtectedConfig(ServiceConfigPath, BackendUrl, ApiKey, SharePath, True);
    end;

    if UsesServiceConfig() then begin
      if WizardIsTaskSelected('autostart') then StartKind := 'auto' else StartKind := 'demand';
      if not InstallOrUpdateService(StartKind) then
        MsgBox('The Windows Service could not be registered. Open an elevated Command Prompt and check sc.exe, then re-run setup or configure the service from the dashboard.',
          mbError, MB_OK)
      else if (StartKind = 'auto') or WizardIsTaskSelected('startservice') then begin
        if not StartAgentService() then
          MsgBox('The service was registered but did not report Running within 15 seconds. Check Services (services.msc) for "Sentinel-X Agent" and the Windows Event Log, or start it from the dashboard.',
            mbError, MB_OK);
      end;
    end else begin
      // Service not selected: remove an older service installation from a previous version.
      RemoveAgentService();
    end;
  end;
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  UserConfigPath := ExpandConstant('{localappdata}\SentinelX\agent.json');
  ServiceConfigPath := ExpandConstant('{commonappdata}\SentinelX\agent.json');
  RemoveServiceOnUninstall := False;
  RemoveConfigOnUninstall := False;

  if ServiceExists() then
    RemoveServiceOnUninstall := MsgBox(
      'Stop and remove the Sentinel-X Agent Windows Service?' + #13#10#13#10 +
      'Choose Yes to remove the service from Windows. Choose No to leave it registered.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON1) = IDYES;

  if FileExists(UserConfigPath) or FileExists(ServiceConfigPath) then
    RemoveConfigOnUninstall := MsgBox(
      'Remove the saved Agent configuration and device key?' + #13#10#13#10 +
      'Choose No to keep them for a later reinstall or upgrade.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then begin
    if RemoveServiceOnUninstall then
      RemoveAgentService();
  end else if CurUninstallStep = usPostUninstall then begin
    if RemoveConfigOnUninstall then begin
      if FileExists(UserConfigPath) then DeleteFile(UserConfigPath);
      if FileExists(ServiceConfigPath) then DeleteFile(ServiceConfigPath);
      RemoveDir(ExtractFileDir(UserConfigPath));
      RemoveDir(ExtractFileDir(ServiceConfigPath));
    end;
  end;
end;
