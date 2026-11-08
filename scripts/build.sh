#!/bin/bash
# 标准构建：主构建 + 六构建矩阵 + capabilities 自检
# 用法：./scripts/build.sh          全部构建
#       ./scripts/build.sh main    仅主构建（全协议生产二进制）
#       ./scripts/build.sh matrix  仅六构建矩阵
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -x /usr/local/go/bin/go ] && ! command -v go >/dev/null 2>&1; then
    PATH=/usr/local/go/bin:$PATH
fi

TARGET="${1:-all}"

build_main() {
    echo "==> 主构建（生产用，包含 VLESS + Reality + ML-KEM-768 + Hysteria2 + Shadowsocks 出站）"
    go build -trimpath -ldflags="-s -w" -o mini-xray-agent ./cmd/mini-xray-agent
}

build_matrix() {
    echo "==> 六构建矩阵（按编译标签彻底剔除未启用协议与传输层依赖）"
    mkdir -p build
    go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless' -o build/vless-direct ./cmd/mini-xray-agent
    go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_shadowsocks_outbound' -o build/vless-ss ./cmd/mini-xray-agent
    go build -trimpath -ldflags="-s -w" -tags 'minimal with_hysteria2' -o build/hy2-direct ./cmd/mini-xray-agent
    go build -trimpath -ldflags="-s -w" -tags 'minimal with_hysteria2 with_shadowsocks_outbound' -o build/hy2-ss ./cmd/mini-xray-agent
    go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_hysteria2' -o build/vless-hy2-direct ./cmd/mini-xray-agent
    go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_hysteria2 with_shadowsocks_outbound' -o build/vless-hy2-ss ./cmd/mini-xray-agent
    echo "==> capabilities 自检"
    for b in build/vless-direct build/vless-ss build/hy2-direct build/hy2-ss build/vless-hy2-direct build/vless-hy2-ss; do
        printf '%-24s ' "$b"; ./$b capabilities | grep build_id
    done
}

case "$TARGET" in
    main) build_main ;;
    matrix) build_matrix ;;
    all) build_main; build_matrix ;;
    *) echo "用法: $0 [main|matrix|all]"; exit 2 ;;
esac
