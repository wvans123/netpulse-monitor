@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Starting NetPulse Monitor (Demo Preview Mode)...
NetPulse-Windows-amd64.exe --demo %*
if %errorlevel% neq 0 pause
