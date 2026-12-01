#!/bin/bash
# 构建脚本（仅依赖 Go 标准库与 golang.org/x/crypto，不内嵌代理内核）
# 用法：./scripts/build.sh            构建当前平台二进制
#       ./scripts/build.sh linux      交叉编译 linux/amd64 与 linux/arm64 生产二进制
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -x /usr/local/go/bin/go ] && ! command -v go >/dev/null 2>&1; then
    PATH=/usr/local/go/bin:$PATH
fi

TARGET="${1:-local}"

build_local() {
    echo "==> 构建 mini-agent-shell"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o mini-agent-shell ./cmd/mini-agent-shell
    ./mini-agent-shell adapters
    ./mini-agent-shell capabilities -core mita
}

build_linux() {
    mkdir -p build
    echo "==> 交叉编译 linux/amd64 与 linux/arm64"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o build/mini-agent-shell-linux-amd64 ./cmd/mini-agent-shell
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o build/mini-agent-shell-linux-arm64 ./cmd/mini-agent-shell
    ls -lh build/mini-agent-shell-linux-*
}

case "$TARGET" in
    local) build_local ;;
    linux) build_linux ;;
    all) build_local; build_linux ;;
    *) echo "用法: $0 [local|linux|all]"; exit 2 ;;
esac
