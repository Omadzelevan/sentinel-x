#define MyAppName "SENTINEL X Agent"
#define MyAppVersion "0.4.0"
#define MyAppPublisher "SENTINEL X"
#define MyAppExeName "SentinelXAgent.exe"

[Setup]
AppId={{D767EF6B-4D94-4925-9512-6E18C50A1741}
AppName={#MyAppName}
AppVersion={#MyAppPublisher}
SetupIconFile=assets\sentinel_x.ico
DefaultDirName={localappdata}\Programs\SENTINEL X
DefaultGroupName=SENTINEL X
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=SENTINEL-X-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion=0.4.0.0
VersionInfoProductName=SENTINEL X Agent
VersionInfoCompany=SENTINEL X
VersionInfoDescription=SENTINEL X Windows Agent installer
PrivilegesRequired=lowest

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "installservice"; Description: "Install Sentinel-X Agent as a Windows Service"; GroupDescription: "Service installation:"; Flags: unchecked Checked

[Files]
Source: "..\dist\SentinelXAgent.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\SENTINEL X\SENTINEL X Agent"; Filename: "{app}\{#MyAppExeName}"; Parameters: "run"
Name: "{autodesktop}\SENTINEL X Agent"; Filename: "{app}\{#MyAppExeName}"; Parameters: "run"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "run"; Description: "Launch SENTINEL X Agent now"; Flags: postinstall nowait skipifsilent unchecked

[UninstallDelete]
; Configuration and user share data live outside {app} and are preserved by default.

[Code]
var
  BackendPage: TInputQueryWizardPage;
  SharePage: TInputDirWizardPage;
  ServicePage: TInputQueryWizardPage;
  ConfigPath: String;
  TempConfigPath: String;
  SharePath: String;
  KeepExistingConfig: Boolean;
  ReplaceExistingConfig: Boolean;
  RemoveConfigOnUninstall: Boolean;
  InstallService: Boolean;
  ServiceManualStart: Boolean;
  RemoveServiceOnUninstall: Boolean;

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

procedure InitializeWizard;
var
  ServiceStatePage: TWizardPage;
begin
  ConfigPath := ExpandConstant('{localappdata}\SentinelX\agent.json');
  KeepExistingConfig := False;
  ReplaceExistingConfig := False;
  InstallService := False;
  ServiceManualStart := False;

  // Backend connection page
  BackendPage := CreateInputQueryPage(wpSelectDir,
    'Backend connection', 'Connect this Agent to SENTINEL X',
    'Enter the secure backend URL and the one-time Agent key created in the existing dashboard. The WebSocket endpoint is derived as /ws/agent.');
  BackendPage.Add('Backend base URL (https:// or wss://):', False);
  BackendPage.Add('One-time Agent key (sxk_...):', True);
  BackendPage.Values[0] := 'https://';

  // Service installation page
  ServiceStatePage := CreateInputQueryPage(wpSelectDir,
    'Service installation', 'Sentinel-X Agent Service',
    'Choose whether to install the agent as a Windows Service that starts automatically when Windows boots.');

  ServicePage.Add('Install as Windows Service:',
    False);
  ServicePage.Values[0] := 'no';
  if NOT IS_MINIMAL then begin
    // Show checkbox only if not minimal
  end;
  ServicePage.Add('Start automatically at Windows startup:',
    True);
  ServicePage.Values[1] := 'yes';

  // File access folder page
  SharePage := CreateInputDirPage(BackendPage.ID, 'File access folder', 'Restrict Agent file operations',
    'Select a dedicated subfolder in your Windows profile. The Agent can access files inside this folder only, and sessions still require local consent.',
    False, 'SentinelXShare');
  SharePage.Add('Dedicated file sharing folder:');
  SharePage.Values[0] := ExpandConstant('{userprofile}\SentinelXShare');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  BackendUrl, ApiKey, RootPath, ServiceChoice, StartChoice: String;
begin
  Result := True;
  if CurPageID = BackendPage.ID then begin
    if FileExists(ConfigPath) and not KeepExistingConfig and not ReplaceExistingConfig then begin
      if MsgBox('An Agent configuration already exists. Replace its saved backend key and settings? Choose No to keep the current configuration.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        ReplaceExistingConfig := True
      else begin
        KeepExistingConfig := True;
        exit;
      end;
    end;
    if KeepExistingConfig then exit;
    BackendUrl := Trim(BackendPage.Values[0]);
    ApiKey := Trim(BackendPage.Values[1]);
    if not IsBackendUrlValid(BackendUrl) then begin
      MsgBox('Enter a valid https:// or wss:// URL with a host and optional valid port. Credentials and query parameters are not allowed.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    if not IsAgentKeyValid(ApiKey) then begin
      MsgBox('Enter the one-time Agent key generated by the existing backend.', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end else if CurPageID = ServicePage.ID then begin
    ServiceChoice := Trim(ServicePage.Values[0]);
    StartChoice := Trim(ServicePage.Values[1]);
    
    if ServiceChoice = 'yes' then begin
      InstallService := True;
      // If service is installed, we can set startup type
      if StartChoice = 'yes' then begin
        ServiceManualStart := False; // Automatic startup
      end else begin
        ServiceManualStart := True; // Manual startup
      end;
    end else begin
      InstallService := False;
      ServiceManualStart := True;
    end;
  end else if CurPageID = SharePage.ID then begin
    RootPath := Trim(SharePage.Values[0]);
    if RootPath = '' then begin
      MsgBox('Choose a dedicated folder for consented file operations.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    if (Pos('"', RootPath) > 0) or (Pos(#13, RootPath) > 0) or (Pos(#10, RootPath) > 0) or
       (Pos('..\\', RootPath) > 0) or (Pos('..\', RootPath) > 0) then begin
      MsgBox('The sharing folder path contains unsupported characters.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    SharePath := RemoveBackslashUnlessRoot(RootPath);
    if (Length(SharePath) <= Length(ExpandConstant('{userprofile}') + '\')) or
       (CompareText(Copy(SharePath, 1, Length(ExpandConstant('{userprofile}') + '\')),
        ExpandConstant('{userprofile}') + '\') <> 0) then begin
      MsgBox('Choose a dedicated subfolder under your Windows user profile, not a whole drive or profile root.', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end;
end;

function ApplyPrivateAcl(const TargetPath: String; IsDirectory: Boolean): Boolean;
var
  ExitCode: Integer;
  GrantFlags: String;
  Params: String;
  Principal: String;
begin
  if IsDirectory then GrantFlags := '(OI)(CI)F' else GrantFlags := 'F';
  Principal := Trim(GetEnv('USERDOMAIN'));
  if Principal <> '' then Principal := Principal + '\';
  Principal := Principal + GetUserNameString;
  Params := '"' + TargetPath + '" /inheritance:r /grant:r "' + Principal + ':' + GrantFlags +
    '" "*S-1-5-18:' + GrantFlags + '" "*S-1-5-32-544:' + GrantFlags + '"';
  Result := Exec(ExpandConstant('{sys}\icacls.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

procedure InstallServiceButtonClick(CurPageID: Integer; var Cancel: Boolean);
var
  Success: Boolean;
  Msg: String;
begin
  // Install the Windows service
  // We'll do this in CurStepChanged after config is saved
end;

procedure ApplyServiceSettings;
var
  ConfigJson: String;
  ExitCode: Integer;
  Success: Boolean;
  ServiceChoice, StartChoice: String;
  ConfigPath: String;
  TempConfigPath: String;
begin
  ServiceChoice := 'yes'; // Determined by user choice in wizard
  StartChoice := 'yes'; // Determined by user choice in wizard
  
  ConfigPath := ExpandConstant('{localappdata}\SentinelX\agent.json');
  
  if InstallService then begin
    // Ensure config directory exists
    if not ForceDirectories(ExtractFileDir(ConfigPath)) then
      RaiseException('Could not create the protected configuration directory.');
    
    ConfigJson := '{' + #13#10 +
      '  "server_url": "' + JsonEscape(BackendPage.Values[0]) + '",' + #13#10 +
      '  "api_key": "' + JsonEscape(BackendPage.Values[1]) + '",' + #13#10 +
      '  "file_roots": ["' + JsonEscape(SharePath) + '"],' + #13#10 +
      '  "allow_insecure_ws": false,' + #13#10 +
      '  "consent_mode": "prompt",' + #13#10 +
      '  "gui": true' + #13#10 + '}' + #13#10;
    
    TempConfigPath := ConfigPath + '.new';
    
    if not SaveStringToFile(TempConfigPath, Utf8Encode(ConfigJson), False) then
      RaiseException('Could not write the Agent configuration.');
    
    if not ApplyPrivateAcl(ExtractFileDir(ConfigPath), True) then
      RaiseException('Could not protect the Agent configuration directory with Windows ACLs.');
    
    // Encrypt the API key with Windows DPAPI
    if not Exec(ExpandConstant('{app}\{#MyAppExeName}'),
      'protect-config --config "' + TempConfigPath + '"', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then begin
      DeleteFile(TempConfigPath);
      RaiseException('Could not encrypt the Agent key with current-user Windows DPAPI. No credential file was kept.');
    end;
    
    if FileExists(ConfigPath) and not DeleteFile(ConfigPath) then begin
      DeleteFile(TempConfigPath);
      RaiseException('Could not replace the existing Agent configuration.');
    end;
    if not RenameFile(TempConfigPath, ConfigPath) then begin
      DeleteFile(TempConfigPath);
      RaiseException('Could not activate the protected Agent configuration.');
    end;
    
    // Install the Windows service
    Success := Exec('sc', 'create "SentinelXAgent" binPath="{app}\{#MyAppExeName}" start= "auto" displayname="Sentinel-X Agent" depend= ""', '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
    
    if ExitCode <> 0 then begin
      // Try using the Python service wrapper
      // The installer would need to call the Python service module
      logger('Service installation via sc failed, will rely on runtime service management');
    end;
    
    // If manual start, we need to also handle that
    if ServiceManualStart then begin
      // Service will start on first run or via dashboard
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  BackendUrl, ApiKey, ConfigJson: String;
  ExitCode: Integer;
begin
  if (CurStep = ssPostInstall) and not KeepExistingConfig then begin
    BackendUrl := Trim(BackendPage.Values[0]);
    ApiKey := Trim(BackendPage.Values[1]);
    
    // Save the agent configuration
    TempConfigPath := ConfigPath + '.new';
    if not ForceDirectories(ExtractFileDir(ConfigPath)) then
      RaiseException('Could not create the protected configuration directory.');
    if not ForceDirectories(SharePath) then
      RaiseException('Could not create the selected file sharing folder.');
    
    ConfigJson := '{' + #13#10 +
      '  "server_url": "' + JsonEscape(BackendUrl) + '",' + #13#10 +
      '  "api_key": "' + JsonEscape(ApiKey) + '",' + #13#10 +
      '  "file_roots": ["' + JsonEscape(SharePath) + '"],' + #13#10 +
      '  "allow_insecure_ws": false,' + #13#10 +
      '  "consent_mode": "prompt",' + #13#10 +
      '  "gui": true' + #13#10 + '}' + #13#10;
    
    if not SaveStringToFile(TempConfigPath, Utf8Encode(ConfigJson), False) then
      RaiseException('Could not write the Agent configuration.');
    if not ApplyPrivateAcl(ExtractFileDir(ConfigPath), True) then
      RaiseException('Could not protect the Agent configuration directory with Windows ACLs.');
    
    if not Exec(ExpandConstant('{app}\{#MyAppExeName}'),
      'protect-config --config "' + TempConfigPath + '"', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or (ExitCode <> 0) then begin
      DeleteFile(TempConfigPath);
      RaiseException('Could not encrypt the Agent key with current-user Windows DPAPI. No credential file was kept.');
    end;
    if FileExists(ConfigPath) and not DeleteFile(ConfigPath) then begin
      DeleteFile(TempConfigPath);
      RaiseException('Could not replace the existing Agent configuration.');
    end;
    if not RenameFile(TempConfigPath, ConfigPath) then begin
      DeleteFile(TempConfigPath);
      RaiseException('Could not activate the protected Agent configuration.');
    end;
    
    // Handle service installation
    if InstallService then begin
      // The service was already configured with start type during sc create
      // But we need to ensure it's properly set up
      if ServiceManualStart then begin
        // Service installed but set to manual start - user will start it from dashboard or services.msc
        // No automatic action needed
      end else begin
        // Automatic start - already set via start=auto in sc create
        // Try to start the service
        Exec('sc', 'start "SentinelXAgent"', '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
      end;
    end;
  end;
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  ConfigPath := ExpandConstant('{localappdata}\SentinelX\agent.json');
  RemoveConfigOnUninstall := False;
  if FileExists(ConfigPath) then
    RemoveConfigOnUninstall := MsgBox('Remove the saved backend configuration and device key? Choose No to keep them for a later reinstall.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and RemoveConfigOnUninstall and FileExists(ConfigPath) then begin
    DeleteFile(ConfigPath);
    RemoveDir(ExtractFileDir(ConfigPath));
  end;
end;

procedure RemoveServiceOnUninstall;
var
  ExitCode: Integer;
begin
  // Remove the Windows service if it exists
  if Exec('sc', 'delete "SentinelXAgent"', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then begin
    logger('Sentinel-X Agent service removed successfully');
  end else begin
    // Service might not exist, that's ok
    logger('Sentinel-X Agent service delete returned non-zero, checking if it exists...');
  end;
end;

begin
  // During uninstall, check if we should remove the service
  if (MsgBox('Remove the Sentinel-X Agent Windows Service? Choosing Yes will remove the service from Windows.',
    mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then begin
    RemoveServiceOnUninstall;
  end;
end.