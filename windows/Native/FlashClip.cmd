@echo off
if "%~1"=="" (
  "%~dp0FlashClip.exe" status
) else (
  "%~dp0FlashClip.exe" %*
)

