@echo off
setlocal
REM DXSO Endpoint Audit Launcher
REM Usage:
REM   Standalone / USB (default): run_audit.bat
REM   Domain Shared Folder (GPO): run_audit.bat "\\FILESERVER\DXSO_AuditDrop$"

set SHARE_ARG=%~1
if "%SHARE_ARG%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0audit.ps1" -Mode USB
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0audit.ps1" -Mode GPO -OutputShare "%SHARE_ARG%" -InternalKmsExpected
)
pause
