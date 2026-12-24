# mini-agent-shell

给宿主机原版代理内核用的轻量级 Xboard / UniProxy 面板对接外壳。

这个项目不把 `xray`、`sing-box`、`hysteria` 或 `mita` 的源码编进二进制，而是在宿主机直接跑官方原版内核，由一个独立的 Go 进程在外部接管用户同步、流量上报、限速、踢人和链式出站；另外内置了一个原生的 SSH 隧道服务端适配器（`-core ssh`）。

生产依赖包括 Go 标准库、`golang.org/x/crypto`（SSH 与原生 Shadowsocks AEAD）和 `golang.org/x/crypto/x509roots/fallback`。CI 检查生产依赖树中没有 `net/http`。Go 运行时默认软内存上限为 64 MiB。纯控制面模式下重启或升级外壳不会动宿主机原有的内核进程，也不影响在线连接；开启本地 SOCKS5 代理或使用内置 `-core ssh` 时，经由外壳转发的连接会在外壳重启时断开（外部内核进程本身不受影响）。

## 支持的内核

| `-core` | 支持协议 | 用户同步方式 | 流量统计 | 限速 / 删用户踢人 | 多节点 / 出站 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `xray` | VLESS (含 REALITY / ML-KEM-768)、VMess、Trojan、SS/SS2022、WS/gRPC/XHTTP | gRPC CLI (`adu`/`rmu`)，不重启内核 | 原生 `StatsService` 或本地 SOCKS5 代理 | 加 `-egress-user-passthrough` 原版可用 | 支持 `-topology-attach`、链式 `-upstream` |
| `singbox` | VLESS、HY2、AnyTLS、VMess、Trojan、SS、TUIC | `sing-box check` 校验后原子替换 + reload，失败回滚 | 默认经由本地 SOCKS5 代理按用户统计 | 默认开启 | 支持 `-topology`、链式 `-upstream` |
| `hysteria` | 官方 Hysteria 2 | 本地 HTTP `/auth` 回调，不改配置不重启 | `GET /traffic` 轮询 | 原生 `POST /kick` 踢人（单用户限速请用 `singbox`） | 节点级 `-upstream`；托管模式支持 v2.14+ 按用户链式（`acl.rules`） |
| `mita` | 官方 Mieru (TCP/UDP) | `mita replace config` + `mita reload` | `mita get metrics` 或本地 SOCKS5 代理 | 节点限速原版可用；单用户限速需打 6 行补丁 | 节点级 `-upstream` |
| `ssh` | 内置 SSH `direct-tcpip` 隧道 | 进程内热更新，不依赖 `sshd` | 内置按用户实时统计 | 原生支持 | 支持多节点（每入站独立 `direct`/`socks5`） |

## 安装与编译

### Linux 安装脚本

打 `v*` tag 时 Actions 会发布 `linux/amd64` 和 `linux/arm64` 静态二进制以及 `SHA256SUMS.txt`。[scripts/install.sh](scripts/install.sh) 默认下载最新版本并校验 SHA256（拉不到或传 `--from-source` 时用本机 Go 编译），把 `PANEL_TOKEN` 写入权限 `0600` 的 `/etc/mini-agent-shell/<service>.env`，并注册带 `MemoryMax=128M`（V2 模式 `512M`）的 systemd 服务。

```bash
# 只安装或更新二进制到 /usr/local/bin/mini-agent-shell
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --binary-only

# 接管宿主机 xray（单节点 + 按用户限速/踢人）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core xray --core-api 127.0.0.1:10085 \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN --panel-node-id 12 \
  --egress-user-passthrough

# 升级二进制并重启运行中的 mini-agent-shell*.service
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --upgrade

# 卸载服务（加 --purge-binary 一并删掉二进制）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --uninstall --service-name mini-agent-shell-xray --purge-binary
```

### 手动编译

```bash
git clone https://github.com/ashvvvvv/mini-agent-shell.git && cd mini-agent-shell
./scripts/build.sh local   # 当前平台
./scripts/build.sh linux   # 交叉编译 linux/amd64 和 linux/arm64 到 build/

./mini-agent-shell adapters
./mini-agent-shell capabilities -core xray
```

## 各内核用法

### 1. Xray (`-core xray`)

宿主机 `/usr/local/etc/xray/config.json` 需要开启本地 API 和用户流量统计：

```json
{
  "stats": {},
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:10085",
    "services": ["HandlerService", "StatsService", "RoutingService"]
  },
  "policy": {
    "levels": {
      "0": {
        "statsUserUplink": true,
        "statsUserDownlink": true
      }
    }
  }
}
```

启动示例：

```bash
# 单节点纯控制面（自动通过 xray api lsi 发现入站，结合面板配置解析 VLESS flow）
mini-agent-shell \
  -core xray -core-bin /usr/local/bin/xray -core-api 127.0.0.1:10085 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 12

# 开启按用户限速、删用户踢人和链式上游（原版 xray 直接可用）
mini-agent-shell \
  -core xray -core-api 127.0.0.1:10085 \
  -egress-user-passthrough -node-rate-mbps 500 \
  -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 12

# 多节点 Attach（不改宿主机 config.json，只按 topology.json 映射入站和节点）
mini-agent-shell \
  -core xray -core-api 127.0.0.1:10085 \
  -topology /etc/mini-agent-shell/topology.json -topology-attach \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN
```

几点注意：
- 开启 `-egress-user-passthrough` 后，程序会通过 `xray api ado` / `adrules -append` 动态注入按用户的本地 SOCKS5 出站和路由规则，退出时自动清理。宿主机配置里不要写无条件全匹配 `inboundTag -> direct` 的规则，把 `direct` 放在 `outbounds[0]` 当默认出口即可。
- 单机在线用户上千时，可以给 Xray 打上 [patches/xray-socks-user-passthrough.patch](patches/xray-socks-user-passthrough.patch) 并设置 `XRAY_EGRESS_DOLLAR_USER=1`，把路由和出站压成单条 `$USER` 规则。
- 没有现成配置时，可以用 `mini-agent-shell xboard-generate-config --core xray ... --out /usr/local/etc/xray/config.json` 从面板直接生成。

### 2. sing-box (`-core singbox`)

```bash
mini-agent-shell \
  -core singbox -core-bin /usr/bin/sing-box -config /etc/sing-box/config.json \
  -node-rate-mbps 500 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 21
```

几点注意：
- 官方 Release 版 `sing-box` 默认没带 `with_v2ray_api`，因此外壳会默认拉起本地 SOCKS5 代理，配合 `auth_user` 规则做按用户计费和限速，`SIGHUP` 重载时不会丢账（不需要计费可设 `SINGBOX_ALLOW_UNACCOUNTED=1` 关闭）。
- 替换配置前会跑 `sing-box check`，保留原文件权限和 Unix `UID/GID`。如果原配置里有排在 `reject` 之前的自定义转发规则（会让流量绕过计费），启动时会直接报错拒绝接管，把 `reject` 挪到前面即可。
- 一台机器跑多个实例时，通过 `SINGBOX_SERVICE`、`SINGBOX_PID_FILE` 或 `SINGBOX_RELOAD_CMD` 指定重载方式。
- 可用 `xboard-generate-config --core singbox --node-mode anytls` 生成 AnyTLS 或双协议配置。

### 3. Hysteria 2 (`-core hysteria`)

宿主机 `/etc/hysteria/config.yaml`（或 `.json`）里配好固定回环端口的 HTTP 鉴权和 `trafficStats`：

```yaml
auth:
  type: http
  http:
    url: http://127.0.0.1:18080/auth
trafficStats:
  listen: 127.0.0.1:9999
  secret: your_secret
```

```bash
mini-agent-shell \
  -core hysteria -config /etc/hysteria/config.yaml \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 22
```

- 鉴权只认真实 UUID/密码，不认数字 UID；用户轮换凭据时只吊销旧凭据并踢掉旧会话，不影响新凭据。
- 在 V2 托管 JSON 模式下，配合官方 Hysteria 2 **v2.14.0+** 支持免补丁按用户自由链式（`/auth` 返回 `<userID>@<outboundID>`，自动生成 `acl.rules` 按 `auth.id endsWith "@<id>"` 分流到对应本地 SOCKS5 路由用户名，按 `GET /traffic` 分落地计费，用户切链式不改配置、不重启；若宿主机版本低于 v2.14.0 将自动拒绝并回滚）。
- 分容器部署拿不到宿主机配置文件，或用了 Hysteria v2.14+ 的 `acl.rules` 时，确认配置无误后可设 `HYSTERIA_TRUST_EXTERNAL_AUTH=1` 跳过静态配置检查。

### 4. Mieru (`-core mita`)

```bash
# Attach 宿主机现有 mita，用户变动走 replace config + reload
mini-agent-shell \
  -core mita -core-bin /usr/bin/mita \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31

# 节点级限速 / 链式上游（原版 mita 直接可用）
mini-agent-shell \
  -core mita -node-rate-mbps 500 -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31
```

需要 `mita` 支持按用户自由链式、按用户限速和即时踢人时，仓库内置的 `Build Patched Mita` Actions 会自动拉取 `enfein/mieru` 最新稳定版并打上 [patches/mita-egress-user-passthrough.patch](patches/mita-egress-user-passthrough.patch) 发布；可直接运行 `scripts/install.sh --install-patched-mita` 下载校验并替换 `mita`，再加 `-egress-user-passthrough` 启动。

### 5. 原生 SSH 隧道 (`-core ssh`)

不依赖宿主机 `sshd` 或外部内核，由 `mini-agent-shell` 自己监听 SSH 端口处理 `direct-tcpip` 转发，支持单节点和 `-topology` 多节点独立 SOCKS5 上游，直连出站内置了私网和回环地址拦截（防 SSRF）。

```bash
# 先从面板生成 ssh.json（首次启动会在同目录自动生成 0600 的 Ed25519 host key）
mini-agent-shell xboard-generate-config \
  --core ssh --panel-url https://panel.example.com --panel-token YOUR_TOKEN \
  --panel-node-id 41 --out /etc/mini-agent-shell/ssh.json

# 启动
mini-agent-shell \
  -core ssh -config /etc/mini-agent-shell/ssh.json \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 41
```

## 多节点 `topology.json`

仓库根目录提供了 [topology.example.json](topology.example.json)：

```json
{
  "nodes": [
    {
      "node_id": "21",
      "node_type": "vless",
      "outbound": {
        "type": "shadowsocks",
        "server": "198.51.100.10",
        "server_port": 8388,
        "method": "2022-blake3-aes-128-gcm",
        "password": "replace-with-ss2022-key"
      }
    },
    {
      "node_id": "22",
      "node_type": "hysteria",
      "outbound": {
        "type": "direct"
      }
    }
  ]
}
```

- `node_type` 支持 `vless`、`hysteria`、`anytls`、`mieru`、`ssh`（`ssh-tunnel`）。
- `tag` 可选，默认 `<protocol>-<node_id>-in`（`hysteria` 前缀为 `hy2`）；`-topology-attach` 模式下只要和宿主机内核里的入站 tag 对得上即可。`listen` 同样可选。
- `outbound.type` 支持 `direct`、`shadowsocks`（含 SS2022）和 `socks5`（`socks`）。

## 实现说明

- 默认能用内核原生统计时只跑控制面，数据流不经过外壳；需要单用户限速、即时踢人、链式上游或 `sing-box` 计费时，外壳才在 `127.0.0.1` 起本地 SOCKS5 (TCP+UDP) 代理。Linux 下无限速的 TCP 转发走 `splice(2)`，面板动态下发限速后原地切到令牌桶，不断现有连接；UDP 用 `sync.Pool` 复用缓冲减少分配。
- V1 计费按 `(inboundTag, uid)` 维护累计值和已确认游标，只有面板 `push` 返回 2xx 才推进游标，面板异常时留在下个周期补报。`-state-file` 检查点落盘默认关闭（因为 Xboard `push` 接口本身没有幂等键，异常重启时强制落盘可能重复记账），有需要可以手动指定路径开启。
- 上下行拆开做独立令牌桶，防止跑满下载时把 TCP ACK 憋死；活跃连接直接登记在对应用户的限速器上，删用户时直接 `Close()` 断开。

## 状态接口与参数

本地状态接口默认监听 `unix:/tmp/mini-agent-shell.sock`（systemd 模式下为 `/run/<service>/stats.sock`），只读，带 `?reset=1` 会返回 `403`：

```bash
curl --unix-socket /run/mini-agent-shell-xray/stats.sock http://localhost/health
curl --unix-socket /run/mini-agent-shell-xray/stats.sock http://localhost/stats
curl --unix-socket /run/mini-agent-shell-xray/stats.sock "http://localhost/stats?delta=1"
```

### 常用参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-core` | `mita` | 适配器：`xray` / `singbox` / `hysteria` / `mita` / `ssh`（`install.sh` 默认 `xray`） |
| `-core-bin` | `""` | 宿主机内核二进制路径，留空按适配器默认名查找 |
| `-core-api` | `""` | 内核控制 API 地址（`xray` 默认 `127.0.0.1:10085`，`hysteria` 默认 `127.0.0.1:9999`） |
| `-config` | `""` | 基础配置文件路径（`singbox` 默认 `/etc/sing-box/config.json`，`hysteria` Attach 模式必填） |
| `-exec-start` | `""` | 可选托管启动命令，systemd Attach 模式留空 |
| `-topology` / `-topology-attach` | `""` / `false` | 多节点拓扑文件路径；加 `-topology-attach` 不覆写宿主机配置 |
| `-egress-user-passthrough` | `false` | 启用本地 SOCKS5 代理按 UUID 鉴权、计费、限速和踢人 |
| `-egress-listen` | `""` | 本地 SOCKS5 监听地址（启用时默认 `127.0.0.1:0`） |
| `-node-rate-mbps` | `0` | 节点级双向共享限速（Mbps，`0` 不限） |
| `-upstream` | `""` | 出口上游：`direct`、`socks5://[user:pass@]host:port`（`socks5h://`）或标准 SS AEAD `ss://method:password@host:port` |
| `-panel-url` / `-panel-token` | `""` | 面板地址和通信 Token |
| `-panel-node-id` / `-panel-node-type` | `""` | 单节点 ID 和类型 |
| `-panel-every` | `1m` | 用户同步与流量上报周期 |
| `-state-file` | `""` | V1 未上报流量检查点默认关闭，V2 默认使用状态目录下的 `outbox.json` |
| `-users` | `""` | 本地静态用户 JSON（无面板调试用） |
| `-api` | `unix:/tmp/mini-agent-shell.sock` | 只读状态接口监听地址，留空关闭 |
| `-procs` / `-mem-limit-mb` / `-gc-percent` | `1` / `64` / `50` | 运行时 `GOMAXPROCS` / `GOMEMLIMIT` / `GOGC` |

### 环境变量

- `XRAY_EGRESS_DOLLAR_USER=1`：`xray` 打补丁后启用单规则 `$USER` 透传
- `SINGBOX_SERVICE` / `SINGBOX_PID_FILE` / `SINGBOX_RELOAD_CMD`：自定义 `sing-box` 重载目标
- `SINGBOX_ALLOW_UNACCOUNTED=1`：关闭 `sing-box` 默认强制的本地 SOCKS5 计费代理
- `HYSTERIA_AUTH_LISTEN` / `HYSTERIA_API_SECRET` / `HYSTERIA_TRUST_EXTERNAL_AUTH`：覆盖 Hysteria 回调地址、密钥或跳过静态配置校验

## 进阶：V2 控制面（非 Xboard / V2Board 专用）

> 注：常规 **Xboard / V2Board（UniProxy V1）** 用户请忽略本节，无需传 `-panel-v2`，直接按上方各内核用法传入 `-panel-url` / `-panel-token` / `-panel-node-id`（或 `-topology`）即可，默认完全保持 V1 模式。

启用 `-panel-v2` 时，每个实例使用独立、持久、仅服务用户可读写的状态目录。首次启动可通过环境变量 `BOOTSTRAP_TOKEN` 或 `-bootstrap-token` 提供一次性入网码，换取正式凭据后进程会原子更新 `-env-file` 的 `PANEL_TOKEN`。

```bash
mini-agent-shell -panel-v2 -core xray -topology-attach -egress-user-passthrough \
  -agent-uid example-01 -panel-url https://agent.example.com \
  -state-dir /var/lib/mini-agent-shell -env-file /etc/mini-agent-shell/agent.env \
  -poll-every 10s -ring-retention 72h
```

- 通过进程管理器运行。收到新拓扑或 `SIGHUP` 后，进程完成末次采样、持久化和有时限的推送，再以 `75` 退出。重启时验证候选配置和监听，成功后晋升，失败则回退。`-retry-topology` 可单次清除失败锁，避免把它写入长期启动参数。`nodes: []` 关闭业务服务，继续对账和接收新配置。
- 默认由外壳生成配置并直接启动 Xray、sing-box 或 Hysteria（`-exec-start` 可覆盖命令，Mita 通过现有守护进程 CLI 加载配置）；接管宿主机现有内核时加 `-topology-attach`。当面板下发跨协议出站目录时：`direct`、`socks5` 以及标准 Shadowsocks AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`，无 plugin）直接由外壳原生出站，不启动额外进程；`SS-2022` / `VLESS` / `Hysteria2` / `Trojan` / `AnyTLS` 等协议由外壳按需拉起回环 `sing-box` 伴生进程（优先使用 `MINI_AGENT_SINGBOX_OUT_BIN` 或宿主机 `PATH` 中的最新 `sing-box`，未安装时后台异步流式下载锁定版本并校验 SHA-256 到 `$STATE_DIR/bin/`，伴生进程异常退出会自动触发重启自愈；Mieru 出站可通过 `MINI_AGENT_MIERU_BIN` 指定路径）。
- SSH 存量节点使用 `-key` 指定原有私钥路径，面板下发的每入站 Ed25519 私钥优先；核对公钥指纹可运行 `mini-agent-shell export-hostkey --key /etc/mini-agent-shell/ssh_host_ed25519_key --public-only`。
- V2 默认使用状态目录下的 `outbox.json` 与 `.acked-ring.jsonl`（默认保留 72 小时）保障幂等上报与超窗对账恢复。

## 开发与测试

目录结构：`cmd/mini-agent-shell`（入口与协调）、`adapter/{xray,singbox,hysteria,mita,ssh}`（各内核适配器）、`core`（接口、IR、用户管理与检查点）、`counter`（原子计数与限速）、`egress`（本地 SOCKS5 与上游转发）、`panelapi`（HTTP/1.1 客户端与同步器）。

```bash
go vet ./...
go test -race -count=1 ./...
./scripts/build.sh linux
```
