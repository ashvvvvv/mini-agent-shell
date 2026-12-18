# 可选补丁：出站 `$USER` 单规则 O(1) 用户透传

> **先看结论**：
> - **官方原版 `xray`（免打补丁！）**：已经**原生支持** `-egress-user-passthrough`！`adapter/xray` 会通过 `xray api ado` + `adrules -append` 批量注入按用户 SOCKS5 出站与路由规则，直接解锁单用户实时双向限速、删人秒踢存量连接、壳子精准计费与链式出站。仅当单机在线用户数达到数千甚至上万级别、希望将出站与路由压缩成 O(1) 单条规则时，才可选打 `xray-socks-user-passthrough.patch` 并加环境变量 `XRAY_EGRESS_DOLLAR_USER=1`。
> - **官方原版 `mita` (Mieru)**：不打补丁即可使用 `mita get metrics` 按 UUID 计费、`-node-rate-mbps` 节点限速与 `-upstream` 链式出站；若需在 `mita` 上解锁 `-egress-user-passthrough`（单用户限速 + 删人秒踢），需要打上仅 6 行的 `mita-egress-user-passthrough.patch`。

---

## 1. `mita` 补丁（[`mita-egress-user-passthrough.patch`](mita-egress-user-passthrough.patch)）

仓库已内置 GitHub Actions（[`.github/workflows/build-mita-patched.yml`](../.github/workflows/build-mita-patched.yml)），支持每周自动检查并手动触发：拉取 `enfein/mieru` 最新稳定 tag、自动打上此 6 行补丁、运行 `go test ./pkg/socks5/...`，并发布 `linux/amd64` 与 `linux/arm64` 静态二进制及 `SHA256SUMS.txt` 到 `mita-patched-<tag>` 与 `mita-patched-latest`（使用 `--latest=false`，不会覆盖 `mini-agent-shell` 自身的 `latest` Release；若上游上下文改动会直接报错提醒）。

在已安装官方 `mita`（或需要直接替换二进制）的宿主机上一键安装/更新补丁版：

```bash
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- --install-patched-mita
```

> 也可与安装命令一起使用（如 `--install-patched-mita --core mita --egress-user-passthrough ...`），或用 `--mita-version v3.41.0` 指定版本。

如需手动从源码编译：

在 `enfein/mieru` 的 `pkg/socks5/handler.go` (`handleForwarding`) 中增加 6 行逻辑：当 `socks5Authentication.user == "$USER"` 时，自动从 `proxyConn.(apicommon.UserContext).UserName()` 读取当前 Mieru 会话用户名（即 Xboard UUID）作为 SOCKS5 认证用户名发给壳子（TCP 与 UDP 通用）。

```bash
git clone --depth 1 --branch v3.39.0 https://github.com/enfein/mieru.git
cd mieru
git apply /path/to/mini-agent-shell/patches/mita-egress-user-passthrough.patch
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o mita ./cmd/mita
```

启动 `mini-agent-shell` 时加上 `-egress-user-passthrough` 即可自动注入 `user: "$USER"`：

```bash
./mini-agent-shell -core mita -egress-user-passthrough \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31
```

---

## 2. `xray` 可选 O(1) 大规模优化补丁（[`xray-socks-user-passthrough.patch`](xray-socks-user-passthrough.patch)）

> **普通节点（数百 ~ 一两千用户）无需此补丁**：原版官方 `xray` 加 `-egress-user-passthrough` 即可直接工作。

在 `XTLS/Xray-core` 的 `proxy/socks/client.go` (`Process`) 中增加 9 行逻辑：当 SOCKS5 出站凭据 `user == "$USER"` 时，自动从 `session.InboundFromContext(ctx).User.Email` 读取当前入站用户 Email 作为 SOCKS5 用户名透传给壳子（TCP 与 UDP 通用，整机仅需 1 条出站 + 1 条路由规则）。

```bash
git clone --depth 1 https://github.com/XTLS/Xray-core.git
cd Xray-core
git apply /path/to/mini-agent-shell/patches/xray-socks-user-passthrough.patch
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o xray ./main
```

配合环境变量启用单规则 `$USER` 模式：

```bash
XRAY_EGRESS_DOLLAR_USER=1 ./mini-agent-shell -core xray -egress-user-passthrough \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 12
```
