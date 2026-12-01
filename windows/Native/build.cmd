@echo off
setlocal
if "%~1"=="" (
  echo Usage: build.cmd output-directory
  exit /b 2
)
set "flashclip_output=%~f1"
set "flashclip_source=%~dp0"
if not exist "%flashclip_output%" mkdir "%flashclip_output%"
pushd "%flashclip_output%"
cl.exe /nologo /std:c++20 /EHsc /O1 /MT /W4 /DUNICODE /D_UNICODE ^
  "%flashclip_source%Main.cpp" "%flashclip_source%State.cpp" "%flashclip_source%Tls.cpp" "%flashclip_source%Files.cpp" "%flashclip_source%Phrase.cpp" ^
  /Fe:FlashClip.exe /link /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup /OPT:REF /OPT:ICF ^
  ws2_32.lib iphlpapi.lib user32.lib gdi32.lib shell32.lib crypt32.lib bcrypt.lib ncrypt.lib secur32.lib
set "flashclip_result=%errorlevel%"
popd
exit /b %flashclip_result%

