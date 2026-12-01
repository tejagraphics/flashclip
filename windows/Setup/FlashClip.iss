#ifndef ReceiverPath
  #define ReceiverPath "..\..\build\native\FlashClip.exe"
#endif
#ifndef OutputPath
  #define OutputPath "..\..\build\artifacts"
#endif

[Setup]
AppId={{DA53757E-D439-4B84-A162-BBD440BC132D}
AppName=FlashClip
AppVersion=1.1.0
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
AppMutex=Local\FlashClip.Native.Run

[Files]
Source: "{#ReceiverPath}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\Native\FlashClip.cmd"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "startup"; Description: "Start FlashClip in the background when I sign in"; Flags: unchecked

[Icons]
Name: "{autoprograms}\FlashClip"; Filename: "{app}\FlashClip.exe"; Parameters: "run"
Name: "{autoprograms}\FlashClip Pair Phone"; Filename: "{cmd}"; Parameters: "/d /k """"{app}\FlashClip.cmd"" pair"""
Name: "{autoprograms}\FlashClip Commands"; Filename: "{cmd}"; Parameters: "/d /k """"{app}\FlashClip.cmd"" help"""

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "FlashClip"; ValueData: """{app}\FlashClip.exe"" run"; Tasks: startup
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "FlashClip"; Flags: dontcreatekey uninsdeletevalue

[Run]
Filename: "{app}\FlashClip.exe"; Parameters: "run"; Description: "Start FlashClip in the background"; Flags: nowait postinstall skipifsilent

