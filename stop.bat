@echo off
setlocal
chcp 65001 >nul
set "LAN_TRANSFER_ROOT=%~dp0"
set "LAN_TRANSFER_STOP_SETUP=$ErrorActionPreference = 'Stop'; $root = $env:LAN_TRANSFER_ROOT; $exe = Join-Path $root 'LAN Transfer.exe'; $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; $runName = 'LAN Transfer Portable';"
set "LAN_TRANSFER_STOP_REG=$key = Get-Item -LiteralPath $runKey -ErrorAction SilentlyContinue; if ($key -and $key.GetValue($runName) -eq ('{0}{1}{0} --autostart' -f [char]34, $exe)) { Remove-ItemProperty -LiteralPath $runKey -Name $runName };"
set "LAN_TRANSFER_STOP_LEGACY=$oldLink = Join-Path ([Environment]::GetFolderPath('Startup')) 'LAN Transfer.lnk'; if (Test-Path -LiteralPath $oldLink) { $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($oldLink); if ($shortcut.Arguments.IndexOf(([char]34 + (Join-Path $root 'run.bat') + [char]34), [StringComparison]::OrdinalIgnoreCase) -ge 0) { Remove-Item -LiteralPath $oldLink -Force } };"
set "LAN_TRANSFER_STOP_PROCESSES=$serviceScripts = @('server.py', 'launcher.py') | ForEach-Object { [regex]::Escape((Join-Path $root $_)) }; $pattern = '(?:^|\s)\x22?(?:' + ($serviceScripts -join '|') + ')\x22?(?:\s|$)'; $bundled = @((Join-Path $root 'python\python.exe'), (Join-Path $root 'python\pythonw.exe')); $processes = @(Get-CimInstance Win32_Process -Filter 'Name LIKE ''python%%.exe''' | Where-Object { $_.CommandLine -match $pattern -or ($bundled -contains $_.ExecutablePath -and $_.CommandLine -match '(?:^|\s)\x22?(?:server|launcher)\.py\x22?(?:\s|$)') }); $processes | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Write-Output ('LAN Transfer processes stopped: ' + $processes.Count);"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "& ([scriptblock]::Create($env:LAN_TRANSFER_STOP_SETUP + $env:LAN_TRANSFER_STOP_REG + $env:LAN_TRANSFER_STOP_LEGACY + $env:LAN_TRANSFER_STOP_PROCESSES))"
set "STOP_EXIT=%ERRORLEVEL%"
if /i not "%~1"=="--no-pause" pause
exit /b %STOP_EXIT%
