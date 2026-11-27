@echo off
chcp 65001 >nul
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges for full Windows packet capture...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Starting NetPulse Monitor (Administrator Mode)...
if exist "NetPulse-Windows-amd64.exe" (
    NetPulse-Windows-amd64.exe %*
) else (
    echo NetPulse-Windows-amd64.exe not found in current folder!
)
if %errorlevel% neq 0 pause
