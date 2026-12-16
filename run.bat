@echo off
setlocal
cd /d "%~dp0" >nul 2>&1
if exist "%~dp0LAN Transfer.exe" (
  "%~dp0LAN Transfer.exe" %* >nul 2>&1
  exit /b
)
set "LAN_TRANSFER_PYTHON=%~dp0python\python.exe"
set "LAN_TRANSFER_PYTHON_FLAGS="
if not exist "%LAN_TRANSFER_PYTHON%" (
  set "LAN_TRANSFER_PYTHON=python.exe"
  where py.exe >nul 2>&1
  if not errorlevel 1 (
    set "LAN_TRANSFER_PYTHON=py.exe"
    set "LAN_TRANSFER_PYTHON_FLAGS=-3"
  )
)

set "LAN_TRANSFER_SCRIPT=%~dp0launcher.py"
set "LAN_TRANSFER_SERVER_FLAGS="
if "%~1"=="" goto launch
if /i "%~1"=="--autostart" goto launch
set "LAN_TRANSFER_SCRIPT=%~dp0server.py"
set "LAN_TRANSFER_SERVER_FLAGS=--no-prompt --open-browser"

:launch
rem Launch the server without attaching it to the calling console.
"%LAN_TRANSFER_PYTHON%" %LAN_TRANSFER_PYTHON_FLAGS% -c "import subprocess, sys; subprocess.Popen([sys.executable, '-B', *sys.argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)" "%LAN_TRANSFER_SCRIPT%" %LAN_TRANSFER_SERVER_FLAGS% %* >nul 2>&1
exit /b
