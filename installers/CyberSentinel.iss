; Inno Setup script for CyberSentinel Enterprise Ultimate (PROJECT PHANTOM SENTINEL).
; Compile on Windows with Inno Setup 6:
;   ISCC.exe installers\CyberSentinel.iss
; Expects the published app in releases\publish (override with /DSourceDir=...).
; If Inno Setup is unavailable, ship the portable self-contained folder/ZIP
; from `dotnet publish` instead and say so in the build report.

#define MyAppName "CyberSentinel Enterprise Ultimate"
#define MyAppVersion "0.2.0"
#define MyAppPublisher "PROJECT PHANTOM SENTINEL"
#define MyAppExeName "CyberSentinel.exe"
#ifndef SourceDir
  #define SourceDir "..\releases\publish"
#endif

[Setup]
AppId={{8E7B1F2A-4C6D-4E5F-9A0B-1C2D3E4F5A6B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\CyberSentinel
DefaultGroupName=CyberSentinel
OutputDir=..\releases
OutputBaseFilename=CyberSentinel-Installer
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
