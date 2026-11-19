# 可选补丁：为官方 `mita` 开启出站 `$USER` 用户透传（Per-UUID 完整能力模式）

> **注意**：未打补丁的官方原版 `mita` 已经可以开箱即用（通过 `-node-rate-mbps` 做节点级限速、通过 `mita get metrics` 做按 UUID 流量统计、通过 `mita reload` 做热更新用户、通过 `-upstream` 做链式出站）。
>
> 仅当你需要让 `mini-agent-shell` 在本地出口中枢里同时解锁 **单用户实时独立限速（不掉线热改速）**、**单用户删除秒踢存量 TCP/UDP 会话**、以及 **壳子层实时鉴权与按 UUID 精准计费** 时，才需要对官方 `enfein/mieru` 打上这个仅 6 行的极简补丁。

## 补丁原理

官方 `mita` 原本在将流量转发到 `egress` SOCKS5 代理时，只支持固定写死的 `socks5Authentication.user`（所有用户共享同一个用户名），导致下游壳子无法区分某条出口连接归属哪个 Mieru UUID。

[`mita-egress-user-passthrough.patch`](mita-egress-user-passthrough.patch) 在 `enfein/mieru` 的 `pkg/socks5/handler.go` (`handleForwarding`) 中增加 6 行逻辑：
- 当 `egress` 配置里的 `socks5Authentication.user` 设为占位符 `"$USER"` 时，自动从当前 Mieru 会话 `proxyConn.(apicommon.UserContext).UserName()` 读取真实用户名（即 Xboard UUID）作为 SOCKS5 认证用户名发给本地壳子，同时保留共享密钥 `password`。
- 对 TCP (`CONNECT`) 与 UDP (`UDP ASSOCIATE`) 均自动生效，且仅需 1 条通用 `egress` 规则，无需为每个用户生成独立代理项。

## 构建步骤

```bash
git clone --depth 1 --branch v3.39.0 https://github.com/enfein/mieru.git
cd mieru
git apply /path/to/mini-agent-shell/patches/mita-egress-user-passthrough.patch

# 编译 mita 服务端二进制
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o mita ./cmd/mita
```

替换宿主机 `/usr/bin/mita` 并重启 `mita` 服务后，启动 `mini-agent-shell` 时加上 `-egress-user-passthrough` 即可：

```bash
./mini-agent-shell \
  -core mita \
  -egress-user-passthrough \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 31
```
