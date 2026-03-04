@echo off
:: Pa55ive - Extension Build (Windows CMD)
powershell -ExecutionPolicy Bypass -File "%~dp0build.ps1"
if %ERRORLEVEL% NEQ 0 pause
