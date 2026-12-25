; Per-user installer (no admin prompt): Start menu entry, optional desktop icon, uninstaller.
; Built by .github/workflows/release.yml; tested by installer/test.ps1.
#define Version ReadIni(SourcePath + "..\rust\Cargo.toml", "package", "version", "")
#if Version == ""
  #error No version found in rust\Cargo.toml
#endif

[Setup]
AppId={{6B0F3D52-8E1C-4C1B-9B7A-5A1D2E7C9F31}
AppName=Spinykit Antivirus
AppVersion={#Version}
AppPublisher=Spinykit
AppPublisherURL=https://spinykit.com
DefaultDirName={localappdata}\Programs\Spinykit
DefaultGroupName=Spinykit
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=SpinykitSetup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force

[Files]
Source: "..\rust\target\release\spinykit.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\rust\target\release\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Create a desktop icon"; Flags: unchecked
Name: "autostart"; Description: "Start with Windows, so protection stays on after a restart"; Check: FirstInstall

[Icons]
Name: "{group}\Spinykit Antivirus"; Filename: "{app}\spinykit.exe"; IconFilename: "{app}\icon.ico"; AppUserModelID: "Spinykit.Antivirus"
Name: "{autodesktop}\Spinykit Antivirus"; Filename: "{app}\spinykit.exe"; IconFilename: "{app}\icon.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\spinykit.exe"; Description: "Start Spinykit Antivirus"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; the hidden ransomware decoys; %LOCALAPPDATA%\Spinykit is handled in [Code]
Type: files; Name: "{userdocs}\!spinykit-guard.docx"
Type: files; Name: "{userdesktop}\!spinykit-guard.docx"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Spinykit"; Flags: uninsdeletevalue
; the same command the app writes (sys.rs, set_autostart_in)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Spinykit"; ValueData: """{app}\spinykit.exe"" --minimized"; Tasks: autostart
; the app's name and icon for notifications, written by the app itself
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\Spinykit.Antivirus"; Flags: dontcreatekey uninsdeletekey
; right-click a file or folder in Explorer
Root: HKCU; Subkey: "Software\Classes\*\shell\Spinykit"; ValueType: string; ValueData: "Scan with Spinykit"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\*\shell\Spinykit"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\icon.ico"
Root: HKCU; Subkey: "Software\Classes\*\shell\Spinykit\command"; ValueType: string; ValueData: """{app}\spinykit.exe"" --scan ""%1"""
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Spinykit"; ValueType: string; ValueData: "Scan with Spinykit"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Spinykit"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\icon.ico"
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Spinykit\command"; ValueType: string; ValueData: """{app}\spinykit.exe"" --scan ""%1"""

[Code]
type
  TProcessInfo = array[0..5] of Cardinal; // PROCESS_BASIC_INFORMATION; the last one is the parent's id

var
  Upgrade: Boolean;

function InitializeSetup: Boolean;
begin
  Upgrade := RegKeyExists(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B0F3D52-8E1C-4C1B-9B7A-5A1D2E7C9F31}_is1');
  Result := True;
end;

// The running app holds a new program frozen while it checks it. If setup ends the app just then, the file the user
// started (this process's parent) stays frozen: the setup never finishes and its file stays in use.
// shortcut: the layout below is that of a 32-bit setup, as Inno Setup 6 always makes
function NtQueryInformationProcess(Process: THandle; InfoClass: Integer; var Info: TProcessInfo; Size: Cardinal; var Got: Cardinal): Integer;
  external 'NtQueryInformationProcess@ntdll.dll stdcall';
function NtResumeProcess(Process: THandle): Integer;
  external 'NtResumeProcess@ntdll.dll stdcall';
function GetCurrentProcess: THandle;
  external 'GetCurrentProcess@kernel32.dll stdcall';
function OpenProcess(Access: Cardinal; Inherit: BOOL; Id: Cardinal): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function CloseHandle(H: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

procedure WakeParent;
var
  Info: TProcessInfo;
  Got: Cardinal;
  Parent: THandle;
begin
  if NtQueryInformationProcess(GetCurrentProcess, 0, Info, 24, Got) <> 0 then
    exit;
  Parent := OpenProcess($0800, False, Info[5]); // PROCESS_SUSPEND_RESUME
  if Parent <> 0 then
  begin
    NtResumeProcess(Parent); // does nothing to one that runs
    CloseHandle(Parent);
  end;
end;

procedure DeinitializeSetup;
begin
  WakeParent;
end;

// an upgrade leaves the user's start-with-Windows choice alone ("checkedonce" ticked it again in a silent upgrade)
function FirstInstall: Boolean;
begin
  Result := not Upgrade;
end;

// Removes our data folder. Quarantine may hold a file taken by mistake, so it only goes if the user says so
// (a silent uninstall keeps it).
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Data: String;
  Keep: Boolean;
  F: TFindRec;
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    // the app keeps running in the tray, so close it before its files are removed; the uninstaller waits for its
    // first program to end before it is done, so that one must be awake by then
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM spinykit.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
    WakeParent;
  end;
  if CurUninstallStep <> usPostUninstall then
    exit;
  Data := ExpandConstant('{localappdata}\Spinykit');
  // the window's browser processes end a moment after the app and hold their files until then
  for Code := 1 to 40 do
  begin
    DelTree(Data + '\webview', True, True, True);
    if not DirExists(Data + '\webview') then
      break;
    Sleep(250);
  end;
  Keep := FindFirst(Data + '\quarantine\*.bin', F);
  if Keep then
  begin
    FindClose(F);
    Keep := SuppressibleMsgBox('Some files are still locked away in quarantine. Delete them for good?' + #13#10#13#10 +
      'If you choose No they stay on this PC, and you can restore them by installing Spinykit again.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) <> IDYES;
  end;
  if not Keep then
    DelTree(Data, True, True, True)
  else if FindFirst(Data + '\*', F) then
  begin
    repeat
      if (F.Name <> '.') and (F.Name <> '..') and (CompareText(F.Name, 'quarantine') <> 0) then
        DelTree(Data + '\' + F.Name, (F.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0, True, True);
    until not FindNext(F);
    FindClose(F);
  end;
end;
