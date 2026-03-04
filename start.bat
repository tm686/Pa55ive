@echo off
:: Pa55ive - Windows CMD launcher
:: Delegates to start.ps1 via PowerShell.
:: If PowerShell execution policy blocks scripts, run this instead:
::   powershell -ExecutionPolicy Bypass -File start.ps1

powershell -ExecutionPolicy Bypass -File "%~dp0start.ps1"
if %ERRORLEVEL% NEQ 0 pause
