#!/usr/bin/env bash
# Build all three binaries into dist/.
set -euo pipefail
cd "$(dirname "$0")/.."
export CGO_ENABLED=0
build() { GOOS=$1 GOARCH=$2 go build -trimpath -ldflags='-s -w' -o "dist/$3" .; }
build windows amd64 ptcp.exe
build darwin arm64 ptcp-darwin-arm64
build linux arm64 ptcp-linux-arm64
