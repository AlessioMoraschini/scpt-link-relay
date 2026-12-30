@echo off
rem Opens the dashboard of the relay through SSH. The first time it asks where the server is and remembers it next to this file.
setlocal
set "CFG=%~dp0dashboard.cfg"
if not exist "%CFG%" (
  set /p "SERVER=User and server, for example ubuntu@chat.example.com: "
  set /p "KEY=Path of the SSH key: "
  setlocal enabledelayedexpansion
  >"%CFG%" echo SERVER=!SERVER!
  >>"%CFG%" echo KEY=!KEY!
  endlocal
)
for /f "usebackq tokens=1,* delims==" %%a in ("%CFG%") do set "%%a=%%b"
echo Open the link below with Ctrl+click. Close this window to close the dashboard.
ssh -i "%KEY%" -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 8787:127.0.0.1:8787 %SERVER% "echo; echo http://127.0.0.1:8787/#token=$(sudo cat /var/lib/scpt-link-relay/dashboard.token); echo; sleep infinity"
pause
