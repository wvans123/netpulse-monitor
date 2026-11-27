# PowerShell build script on Windows
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path dist | Out-Null

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

Write-Host "==> Building dist\NetPulse-Windows-amd64.exe ..."
go build -trimpath -ldflags="-s -w" -o dist\NetPulse-Windows-amd64.exe .
Write-Host "Done! Run dist\start-windows-admin.bat to start."
