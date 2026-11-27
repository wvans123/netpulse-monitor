#!/usr/bin/env bash
set -euo pipefail

mkdir -p dist

echo "==> Building Windows amd64 executable (dist/NetPulse-Windows-amd64.exe)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/NetPulse-Windows-amd64.exe .

echo "==> Building Windows arm64 executable (dist/NetPulse-Windows-arm64.exe)..."
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/NetPulse-Windows-arm64.exe .

echo "==> Building local macOS binary (dist/netpulse-darwin)..."
go build -trimpath -o dist/netpulse-darwin .

ls -lh dist/
echo "Build complete!"
