; Bold Browser installer (Inno Setup 6)
; Builds a per-user Windows setup that installs Bold, creates shortcuts and
; registers Bold as an installed browser (Default apps / Set default programs).
;
; Optional define for CI: /DSourceExe=..\target\x86_64-pc-windows-msvc\release\bold-browser.exe
#ifndef SourceExe
  #define SourceExe "..\target\release\bold-browser.exe"
#endif

#define MyAppName "Bold"
#define MyAppVersion "0.3.1"
#define MyAppPublisher "Bold"
#define MyAppExeName "bold-browser.exe"
#define MyAppIcon "bold.ico"

[Setup]
AppId={{8E2F6C7A-5C1D-4B9E-9A3F-B01DB01D0001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoDescription=Bold Setup
DefaultDirName={localappdata}\Programs\Bold
DefaultGroupName=Bold
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=BoldSetup
SetupIconFile=..\assets\icons\bold-logo.ico
UninstallDisplayIcon={app}\{#MyAppIcon}
UninstallDisplayName={#MyAppName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
LanguageDetectionMethod=locale

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\assets\redist\WebView2Loader.dll"; DestDir: "{app}"; DestName: "WebView2Loader.dll"; Flags: ignoreversion
Source: "..\assets\icons\bold-logo.ico"; DestDir: "{app}"; DestName: "{#MyAppIcon}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\Bold"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppIcon}"; Comment: "Bold"
Name: "{userdesktop}\Bold"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppIcon}"; Tasks: desktopicon; Comment: "Bold"

[Registry]
; --- Capabilities: makes Bold appear in Windows Settings > Default apps -------
Root: HKCU; Subkey: "Software\Bold\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Bold"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Bold\Capabilities"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Bold — private, fast browser with Bold Shield"
Root: HKCU; Subkey: "Software\Bold\Capabilities"; ValueType: string; ValueName: "ApplicationIcon"; ValueData: "{app}\{#MyAppIcon}"
Root: HKCU; Subkey: "Software\Bold\Capabilities\URLAssociations"; ValueType: string; ValueName: "http"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\Bold\Capabilities\URLAssociations"; ValueType: string; ValueName: "https"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\Bold\Capabilities\FileAssociations"; ValueType: string; ValueName: ".htm"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\Bold\Capabilities\FileAssociations"; ValueType: string; ValueName: ".html"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\Bold\Capabilities\FileAssociations"; ValueType: string; ValueName: ".xhtml"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "Bold"; ValueData: "Software\Bold\Capabilities"; Flags: uninsdeletevalue

; --- ProgId used for URL and file associations --------------------------------
Root: HKCU; Subkey: "Software\Classes\BoldHTML"; ValueType: string; ValueName: ""; ValueData: "Bold HTML Document"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\BoldHTML"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "Bold HTML Document"
Root: HKCU; Subkey: "Software\Classes\BoldHTML\Application"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Bold"
Root: HKCU; Subkey: "Software\Classes\BoldHTML\Application"; ValueType: string; ValueName: "ApplicationIcon"; ValueData: "{app}\{#MyAppIcon}"
Root: HKCU; Subkey: "Software\Classes\BoldHTML\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppIcon}"
Root: HKCU; Subkey: "Software\Classes\BoldHTML\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""

; --- StartMenuInternet client registration (legacy Control Panel / Start) -----
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold"; ValueType: string; ValueName: ""; ValueData: "Bold"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold"; ValueType: string; ValueName: "LocalizedString"; ValueData: "Bold"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "Bold"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\Capabilities"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Bold — private, fast browser with Bold Shield"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\Capabilities"; ValueType: string; ValueName: "ApplicationIcon"; ValueData: "{app}\{#MyAppIcon}"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\Capabilities\URLAssociations"; ValueType: string; ValueName: "http"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\Capabilities\URLAssociations"; ValueType: string; ValueName: "https"; ValueData: "BoldHTML"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppIcon}"
Root: HKCU; Subkey: "Software\Clients\StartMenuInternet\Bold\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"""

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,Bold}"; Flags: nowait postinstall skipifsilent
; Silent update installs launch Bold automatically once files are in place.
Filename: "{app}\{#MyAppExeName}"; Flags: nowait; Check: WizardSilent
