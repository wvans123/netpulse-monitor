@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Starting NetPulse Monitor (Standard Mode - No Admin)...
NetPulse-Windows-amd64.exe %*
if %errorlevel% neq 0 pause
