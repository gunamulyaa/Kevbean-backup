; ==============================================================================
; Kevbean Local Backup Agent — Windows Setup Installer (Inno Setup 6)
; Automatically installs kevbean-backup.exe + restic.exe into Program Files,
; stores config.toml & backup_history.db in ProgramData, and starts Windows Service
; (LocalSystem with full Windows VSS privileges for open/locked files).
; ==============================================================================

#define MyAppName "Kevbean Local Backup Agent"
#ifndef MyAppVersion
#define MyAppVersion "0.2.0"
#endif
#define MyAppPublisher "Kevbean"
#define MyAppURL "http://127.0.0.1:8080"

[Setup]
AppId={{9F4E8C21-6B3D-4A72-9D15-3C8F7A2E1B04}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\KevbeanBackupAgent
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#ProjectDir}\dist
OutputBaseFilename=KevbeanBackupAgent-Setup
SetupIconFile={#IconPath}
UninstallDisplayIcon={app}\kevbean.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut to open the Backup Dashboard"; GroupDescription: "Shortcuts:"

[Files]
Source: "{#ProjectDir}\target\release\kevbean-backup.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ResticPath}"; DestDir: "{app}"; DestName: "restic.exe"; Flags: ignoreversion
Source: "{#ProjectDir}\config.example.toml"; DestDir: "{commonappdata}\KevbeanBackupAgent"; DestName: "config.toml"; Flags: onlyifdoesntexist
Source: "{#ProjectDir}\rules\*"; DestDir: "{commonappdata}\KevbeanBackupAgent\rules"; Flags: ignoreversion recursesubdirs createallsubdirs onlyifdoesntexist
Source: "{#IconPath}"; DestDir: "{app}"; DestName: "kevbean.ico"; Flags: ignoreversion
Source: "{#ProjectDir}\installer\Open Dashboard.url"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Kevbean Backup Dashboard"; Filename: "{app}\Open Dashboard.url"; IconFilename: "{app}\kevbean.ico"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Kevbean Backup Dashboard"; Filename: "{app}\Open Dashboard.url"; IconFilename: "{app}\kevbean.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\kevbean-backup.exe"; Parameters: "service install --config ""{commonappdata}\KevbeanBackupAgent\config.toml"" --db-path ""{commonappdata}\KevbeanBackupAgent\backup_history.db"""; Flags: runhidden waituntilterminated; StatusMsg: "Registering Kevbean Backup Windows Service (LocalSystem + VSS)..."
Filename: "{app}\kevbean-backup.exe"; Parameters: "service start"; Flags: runhidden waituntilterminated; StatusMsg: "Starting Kevbean Backup Service..."
Filename: "http://127.0.0.1:8080"; Description: "Open Kevbean Backup Dashboard (http://127.0.0.1:8080)"; Flags: shellexec postinstall skipifsilent

[UninstallRun]
Filename: "{app}\kevbean-backup.exe"; Parameters: "service stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopKevbeanSvc"
Filename: "{app}\kevbean-backup.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallKevbeanSvc"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('sc.exe', 'stop KevbeanBackupAgent', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
  Exec('taskkill.exe', '/F /IM kevbean-backup.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM backup-agent.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(800);
  Result := '';
end;
