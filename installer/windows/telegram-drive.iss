; Telegram Drive Windows installer (Inno Setup)
;
; Inno Setup: one setup file, a built-in agreement page, and
; service install/uninstall cleanup in the script. The tool is
; free and its output carries no license conflict with GPL-3.0.
;
; Build: cargo build --release (td-app, td-service), place
; winfsp-x64.dll and the WinFsp installer next to this script,
; then run ISCC telegram-drive.iss

#define AppName "Telegram Drive"
#define AppVersion "0.1.0"
#define ServiceName "TelegramDriveService"

[Setup]
AppId={{8F3A2C41-6B7D-4E2A-9C15-7E1E6A11D21E}}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\Telegram Drive
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputBaseFilename=TelegramDriveSetup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
LicenseFile=agreement.txt
WizardStyle=modern
UninstallDisplayName={#AppName}
SetupIconFile=..\..\assets\logo.ico
UninstallDisplayIcon={app}\TelegramDrive.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\..\app\target\release\td-app.exe"; DestDir: "{app}"; DestName: "TelegramDrive.exe"; Flags: ignoreversion
Source: "..\..\app\target\release\td-service.exe"; DestDir: "{app}"; DestName: "TelegramDriveService.exe"; Flags: ignoreversion
Source: "..\..\assets\logo.ico"; DestDir: "{app}"; DestName: "TelegramDrive.ico"; Flags: ignoreversion
Source: "winfsp-x64.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "winfsp-installer.msi"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\TelegramDrive.exe"; IconFilename: "{app}\TelegramDrive.ico"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\TelegramDrive.exe"; IconFilename: "{app}\TelegramDrive.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Desktop icon"; Flags: unchecked

[Run]
; Install WinFsp if missing, then the service, then open the app.
Filename: "msiexec.exe"; Parameters: "/i ""{tmp}\winfsp-installer.msi"" /quiet /norestart"; StatusMsg: "Installing drive support..."; Flags: runhidden waituntilterminated; Check: WinFspMissing
Filename: "sc.exe"; Parameters: "create {#ServiceName} binPath= ""{app}\TelegramDriveService.exe --mount T:"" start= auto DisplayName= ""Telegram Drive Service"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden waituntilterminated
Filename: "{app}\TelegramDrive.exe"; Description: "Open Telegram Drive"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Drive and service both go; nothing is left behind.
Filename: "sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"

[Code]
function WinFspMissing: Boolean;
begin
  Result := not FileExists(ExpandConstant('{commonpf}\WinFsp\bin\winfsp-x64.dll'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  CacheDir: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    { Ask before deleting the cache, never silently.
      Channel data is never touched. }
    CacheDir := ExpandConstant('{localappdata}\Telegram Drive\cache');
    if DirExists(CacheDir) then
    begin
      if MsgBox('Delete the local cache on this PC?' + #13#10 +
                'Your files in Telegram are not touched.',
                mbConfirmation, MB_YESNO) = IDYES then
        DelTree(CacheDir, True, True, True);
    end;
  end;
end;
