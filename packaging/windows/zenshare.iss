[Setup]
AppId={{8E9B7D42-5C3A-4F6E-9B1A-2D8F4C7E3A10}}
AppName=ZenShare
AppVersion=0.1.0
AppPublisher=ZenShare
DefaultDirName={autopf}\ZenShare
DisableProgramGroupPage=yes
OutputDir=..\..\dist
OutputBaseFilename=ZenShare-0.1.0-win-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Code]
procedure KillOldProcess;
var
  ResultCode: Integer;
begin
  Exec('taskkill', '/F /IM ZenShare.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function InitializeSetup(): Boolean;
begin
  KillOldProcess;
  Result := True;
end;

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: checkedonce
Name: "launchAtStartup"; Description: "{cm:AutoStartProgram,ZenShare}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\..\dist\ZenShare-0.1.0-win-x64-portable\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "test-mishare.ps1,v2-test.txt"

[Icons]
Name: "{autoprograms}\ZenShare"; Filename: "{app}\ZenShare.exe"
Name: "{autodesktop}\ZenShare"; Filename: "{app}\ZenShare.exe"; Tasks: desktopicon
Name: "{userstartup}\ZenShare"; Filename: "{app}\ZenShare.exe"; WorkingDir: "{app}"; Tasks: launchAtStartup

[Run]
Filename: "{app}\ZenShare.exe"; Description: "{cm:LaunchProgram,ZenShare}"; Flags: runascurrentuser nowait postinstall skipifsilent
