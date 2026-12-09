; Inno Setup script for pentoolkit  -  builds a per-user setup.exe that
; installs pentoolkit.exe and adds it to the user PATH.
; Compile with:  iscc packaging\pentoolkit.iss   (produces dist\pentoolkit-setup.exe)

#define MyAppName "pentoolkit"
#define MyAppDisplayName "PenTestToolkit by Tecspypie"
#define MyAppVersion "0.5.0"
#define MyAppPublisher "Tecspypie"
#define MyAppExeName "pentoolkit.exe"

[Setup]
AppId={{B3A8B0B2-9C4E-4E2A-9E1A-7C6F2F0A1D01}
AppName={#MyAppDisplayName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppDisplayName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=pentoolkit-setup
Compression=lzma2
SolidCompression=yes
ChangesEnvironment=yes
WizardStyle=modern
SetupIconFile=pentoolkit.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\pentoolkit-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\pentoolkit\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\PenTestToolkit Desktop"; Filename: "{app}\pentoolkit-desktop.exe"
Name: "{group}\Command-line help"; Filename: "{cmd}"; Parameters: "/k ""{app}\{#MyAppExeName}"" -h"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}"; Check: NeedsAddPath(ExpandConstant('{app}'))

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Lowercase(Param) + ';', ';' + Lowercase(OrigPath) + ';') = 0;
end;
