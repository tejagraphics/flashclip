#ifndef ReceiverPath
  #define ReceiverPath "..\..\build\native\FlashClip.exe"
#endif
#ifndef OutputPath
  #define OutputPath "..\..\build\artifacts"
#endif

[Setup]
AppId={{DA53757E-D439-4B84-A162-BBD440BC132D}
AppName=FlashClip
AppVersion=1.3.0
AppPublisher=FlashClip
DefaultDirName={localappdata}\Programs\FlashClip
DefaultGroupName=FlashClip
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\FlashClip.exe
OutputDir={#OutputPath}
OutputBaseFilename=FlashClip-Setup-x64
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "{#ReceiverPath}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\Native\FlashClip.cmd"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "startup"; Description: "Start FlashClip in the background when I sign in"; Flags: unchecked

[Icons]
Name: "{autoprograms}\FlashClip"; Filename: "{app}\FlashClip.exe"; Parameters: "setup"
Name: "{autoprograms}\FlashClip Pair Phone"; Filename: "{app}\FlashClip.exe"; Parameters: "setup"
Name: "{autoprograms}\FlashClip Commands"; Filename: "{cmd}"; Parameters: "/d /k """"{app}\FlashClip.cmd"" help"""

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "FlashClip"; ValueData: """{app}\FlashClip.exe"" run"; Tasks: startup
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "FlashClip"; Flags: dontcreatekey uninsdeletevalue

[Run]
Filename: "{app}\FlashClip.exe"; Parameters: "run"; Flags: nowait runhidden
Filename: "{app}\FlashClip.exe"; Parameters: "setup"; Description: "Open FlashClip Setup"; Flags: nowait postinstall skipifsilent

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode, Attempt: Integer;
  InstalledExe: String;
begin
  Result := '';
  if not CheckForMutexes('Local\FlashClip.Native.Run') then
    Exit;
  InstalledExe := ExpandConstant('{app}\FlashClip.exe');
  if FileExists(InstalledExe) then
    Exec(InstalledExe, 'stop', '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
  for Attempt := 1 to 60 do
  begin
    if not CheckForMutexes('Local\FlashClip.Native.Run') then
      Exit;
    Sleep(200);
  end;
  Result := 'FlashClip is still running. Close the setup window and stop the receiver, then retry.';
end;

