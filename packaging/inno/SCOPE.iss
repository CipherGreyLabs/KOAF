#define MyAppName "SCOPE"
#ifndef MyAppVersion
  #error MyAppVersion must be passed from the SCOPE source version
#endif
#define MyAppPublisher "CipherGreyLabs"
#define MyAppExeName "scope-windows-x64.exe"
#ifndef SourceDir
  #define SourceDir "..\..\release-windows"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\release-windows"
#endif

[Setup]
AppId={{C6DE4D25-8214-4A20-B696-C86A628644CB}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/CipherGreyLabs/SCOPE
AppSupportURL=https://github.com/CipherGreyLabs/SCOPE/issues
DefaultDirName={localappdata}\Programs\SCOPE
DefaultGroupName=SCOPE
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=SCOPE-Setup-x64
SetupIconFile=..\..\packaging\scope.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ChangesAssociations=no
AllowNoIcons=yes
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany=CipherGreyLabs
VersionInfoDescription=SCOPE installer
VersionInfoProductName=SCOPE
VersionInfoProductVersion={#MyAppVersion}
VersionInfoOriginalFileName=SCOPE-Setup-x64.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\scope-windows-x64.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\scope-cli-x64.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; DestName: "README.md"; Flags: ignoreversion
Source: "..\..\docs\WINDOWS.md"; DestDir: "{app}"; DestName: "WINDOWS.md"; Flags: ignoreversion

[Icons]
Name: "{group}\SCOPE"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\SCOPE"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch SCOPE"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: dirifempty; Name: "{app}"
