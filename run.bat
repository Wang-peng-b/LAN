@echo off
setlocal
cd /d "%~dp0"
if exist "%~dp0LAN Transfer.exe" (
  "%~dp0LAN Transfer.exe" %*
  exit /b
)
if exist "%~dp0python\python.exe" (
  "%~dp0python\python.exe" "%~dp0server.py" --no-prompt --open-browser %*
  exit /b
)
where py.exe >nul 2>nul
if not errorlevel 1 (
  py.exe -3 "%~dp0server.py" --no-prompt --open-browser %*
  exit /b
)
where python.exe >nul 2>nul
if not errorlevel 1 (
  python.exe "%~dp0server.py" --no-prompt --open-browser %*
  exit /b
)
echo Extract the complete LAN Transfer portable ZIP to run without installing Python.
exit /b 1
