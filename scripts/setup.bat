@echo off
rem Installs Rust / Npcap SDK / Npcap if needed, then builds Packetarium.
rem Extra arguments are passed through, e.g.:  scripts\setup.bat -Run   or   scripts\setup.bat -SkipBuild
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
if errorlevel 1 (
  echo.
  echo Setup failed - see the messages above.
)
pause
