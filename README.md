# mini-agent-shell

**纯 Go 标准库（零第三方依赖、零 `net/http`）、超低内存的外置节点伴生壳（External Core Sidecar Shell）。**

本项目定位非常明确：**先在宿主机装好你喜欢的官方代理内核，再装这个 ~6 MB（实测常驻内存 ~13 MB）的单文件伴生壳去 Attach 接管**——不内嵌、不捆绑、不魔改任何代理内核源码，直接为宿主机现网运行的 **`xray`**、**`sing-box`**、**`hysteria` (Hysteria 2)** 与 **`mita` (Mieru)** 赋予完整的 Xboard / UniProxy 面板对接、流量计费、限速、踢人与链式出站能力。

---

## 四大官方内核能力对比

| 官方内核 (`-core`) | 支持协议 / 套 Cloudflare | 用户同步方式 | 计费来源 | 单用户限速 & 删人秒踢 | 多节点不同落地出站 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`xray`** | VLESS / VMess / Trojan / SS / SS2022<br>**原生兼容套 CF**（WS / gRPC / HTTPUpgrade / XHTTP + Nginx/Caddy） | gRPC API (`adu`/`rmu`)<br>**0 重启、不断流** | 原生 `StatsService` 或本地 SOCKS5 中枢 | 免补丁开启 `-egress-user-passthrough` 即支持 | 原生支持（`-topology-attach`） |
| **`singbox`** | VLESS+REALITY / **套 CF WS·gRPC·HTTPUpgrade** / Hysteria2 / AnyTLS / VMess / Trojan / SS / TUIC | `sing-box check` 校验 + 保留权限/UID/GID 原子替换 + 单实例 `reload`（失败自动回滚） | 自动开启本地 SOCKS5 Per-UUID 中枢（`SIGHUP` 零丢账） | 默认开箱即用 | 支持（Topology / 双协议） |
| **`hysteria`** | 独立官方 Hysteria 2（QUIC/UDP） | 纯标准库 Keep-Alive HTTP 回调<br>**0 改配置、0 重启** | 原生 `GET /traffic`（基线去重 + 抗重启归零） | 原生 `POST /kick`（含失败重试、轮换踢旧会话、`/online` 崩溃对账）；单用户限速请用 `singbox` | 节点级出口限速 / `-upstream` |
| **`mita`** | 官方 Mieru（TCP / UDP） | `mita replace config` + `mita reload`<br>**0 断流** | `mita get metrics` 或本地 SOCKS5 中枢 | 节点限速免补丁；单用户限速需 6 行补丁 | 节点级 `-upstream` 链式出站 |

> **核心特性一览**：
> 1. **Xboard / UniProxy 面板对接**：支持单节点、双节点及多节点 Topology；两阶段防丢账上报（`SnapshotDelta -> CommitSnapshot`）；默认无状态不写磁盘，可选 `-state-file` 持久化检查点（坏文件自动 `.corrupt` 备份，并发写盘与提交严格串行）。
> 2. **高性能出口控制中枢（`egress/socks5` + `egress/upstream`）**：TCP 无活跃限速自动走 Linux `splice(2)` 零拷贝快路径，开启限速无缝切 16KB 池化双向令牌桶不断流；UDP 零堆分配原地编码 + 1MB 缓冲；`-upstream` 原生支持 `direct` 与 `socks5://[user:pass@]host:port`（TCP + UDP 帧透传）。
> 3. **安全与运维护栏**：纯标准库零 `net/http`；`/stats` 本地接口严格只读（拒绝 `?reset=1` 返回 `403`）；Hysteria2 严格凭据鉴权（拒绝数字 ID/用户名冒充，改备注名不误踢）；`sing-box` 严格保留原有 `reject`/`block` 安全规则优先级并拦截绕过计费的前置分流。

---

## 一键安装、升级与卸载（Linux systemd）

项目通过 GitHub Actions（[.github/workflows/release.yml](.github/workflows/release.yml)）自动发布 `linux/amd64` 与 `linux/arm64` 静态二进制及 `SHA256SUMS.txt`。[scripts/install.sh](scripts/install.sh) 会自动识别架构、校验 SHA256（若未发版或指定 `--from-source` 则自动回退本机 Go 源码编译），并将 `PANEL_TOKEN` 隔离写入 `0600` 权限的 `/etc/mini-agent-shell/<service>.env`。

### 1. 仅安装 / 更新二进制（`/usr/local/bin/mini-agent-shell`）

```bash
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --binary-only
```

### 2. 一键接管宿主机官方 `xray`（单节点 + 免补丁 Per-UUID）

```bash
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core xray \
  --core-api 127.0.0.1:10085 \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 12 \
  --egress-user-passthrough
```

### 3. 一键接管多节点套 CF `xray`（`-topology-attach`，不覆盖现网配置）

```bash
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --service-name mini-agent-shell-la \
  --core xray \
  --core-api 127.0.0.1:10085 \
  --topology /etc/mini-agent-shell/topology.json \
  --topology-attach \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN
```

### 4. 一键接管宿主机官方 `sing-box` / `hysteria` / `mita`

```bash
# sing-box（自动开启 Per-UUID 精准计费，自动放行配置目录写权限以支持原子替换与回滚）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core singbox \
  --config /etc/sing-box/config.json \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 21

# 独立官方 hysteria（Hysteria 2，需先配好 auth.type: http 与 trafficStats）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core hysteria \
  --config /etc/hysteria/config.yaml \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 22

# 官方 mita (Mieru)
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core mita \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 31
```

### 5. 一键升级与卸载

```bash
# 升级二进制并自动平滑重启所有运行中的 mini-agent-shell*.service
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --upgrade

# 卸载指定伴生服务（加 --purge-binary 一并删除 /usr/local/bin/mini-agent-shell）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --uninstall --service-name mini-agent-shell-xray --purge-binary
```

### 6. 手动从源码编译（零外部依赖）

```bash
git clone https://github.com/ashvvvvv/mini-agent-shell.git && cd mini-agent-shell
./scripts/build.sh local   # 当前平台
./scripts/build.sh linux   # 交叉编译 linux/amd64 & linux/arm64
./mini-agent-shell adapters
```

---

## 数据面架构

```text
                        ┌────────────────────────────────────┐        ┌─────────────────────────────────────────┐
客户端 ──(直连 / 套 CF)──▶│  宿主机官方内核                     │─127.0.0.1─▶│      mini-agent-shell (出口控制中枢)     │
                        │  xray / sing-box / hysteria / mita │ (SOCKS5)  │ · 动态 UUID 鉴权 & 删用户秒踢存量连接     │
                        └────────────────────────────────────┘        │ · 节点/单用户双层双向令牌桶限速            │
                                           ▲                          │ · 无活跃限速走 Linux splice(2) 零拷贝      │
                                  控制面热同步 & 指标采集                 │ · 零堆分配 UDP 转发 + 1MB 回环缓冲         │
                                           │                          └────────────────────┬────────────────────┘
                                 Xboard / UniProxy 面板                                    │
                                                                    direct 直连 或 -upstream socks5://... (链式多跳)
```

> 注：在多节点各自有独立落地出站（如 `xray` 路由到多个 SS2022 落地）或原生计费模式下，可不开启 `-egress-user-passthrough`，由 `mini-agent-shell` 纯走控制面 API 零重启同步用户与分入站精准计费。

---

## 快速上手 1：官方 `xray`（推荐首选 · 零重启 · 原生套 CF）

### 场景 1：单节点 Attach（支持 VLESS/VMess/Trojan/SS/SS2022 及套 CF）

确保宿主机 `/usr/local/etc/xray/config.json` 已开启本地 `api`（`127.0.0.1:10085`，含 `HandlerService`、`StatsService`、`RoutingService`）与 `stats` + `policy.levels.0` 用户统计开关。外壳会自动通过 `xray api lsi` 发现现网入站（支持自定义 Tag、Unix Socket、WS/gRPC/HTTPUpgrade/XHTTP，且只在 `REALITY` 入站自动补 `xtls-rprx-vision`，绝不破坏套 CF 传输层）：

```bash
/usr/local/bin/mini-agent-shell \
  -core xray \
  -core-bin /usr/local/bin/xray \
  -core-api 127.0.0.1:10085 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 12
# 若面板节点类型为 vmess/trojan，额外加 -panel-node-type vmess 或 trojan
```

### 场景 2：原版 `xray` 免补丁开启 Per-UUID 限速 + 删人秒踢 + 链式出站

无需修改或重编 `xray`，加上 `-egress-user-passthrough` 即可通过 `ado`/`adrules` 热接管出口并在退出时自动 `rmrules`/`rmo` 卸载回退：

```bash
/usr/local/bin/mini-agent-shell \
  -core xray \
  -core-api 127.0.0.1:10085 \
  -egress-user-passthrough \
  -node-rate-mbps 500 \
  -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 12
```

> 路由提示：`xray api adrules -append` 会将动态规则追加到现有 `routing.rules` 末尾（天然保留你原有的私网 `block` 规则），因此使用出口中枢时请勿在原配置中放置无条件全匹配 `inboundTag -> direct` 的规则（直接把 `direct` 放在 `outbounds[0]` 作默认出口即可）。

### 场景 3：套 Cloudflare + Nginx + 官方 `xray` 多节点独立落地实战（`-topology-attach`）

适合单台机器复用同一个域名与 `443` 端口（Nginx 终结 TLS，按不同 WS/XHTTP/gRPC 路径分流到多个本地 Xray 入站），每个 Xboard 节点各自走直连或不同 SS2022 落地、独立统计流量：

1. **宿主机 `/usr/local/etc/xray/config.json`**（关键片段：开启 `api`/`stats`/`policy`，入站 Tag 按 `vless-<node_id>-in` 命名）：
   ```json
   {
     "stats": {},
     "api": {
       "tag": "api",
       "listen": "127.0.0.1:10085",
       "services": ["HandlerService", "StatsService", "RoutingService"]
     },
     "policy": {
       "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true } }
     },
     "inbounds": [
       {
         "tag": "vless-179-in", "listen": "127.0.0.1", "port": 10086, "protocol": "vless",
         "settings": { "clients": [], "decryption": "none" },
         "streamSettings": { "network": "ws", "security": "none", "wsSettings": { "path": "/ws-direct-path" } }
       },
       {
         "tag": "vless-181-in", "listen": "127.0.0.1", "port": 10087, "protocol": "vless",
         "settings": { "clients": [], "decryption": "none" },
         "streamSettings": { "network": "ws", "security": "none", "wsSettings": { "path": "/ws-relay-path" } }
       }
     ],
     "outbounds": [
       { "tag": "direct", "protocol": "freedom" },
       { "tag": "block", "protocol": "blackhole" },
       {
         "tag": "node-vless-181-out", "protocol": "shadowsocks",
         "settings": { "servers": [{ "address": "198.51.100.10", "port": 54444, "method": "2022-blake3-aes-128-gcm", "password": "YOUR_SS2022_KEY" }] }
       }
     ],
     "routing": {
       "rules": [
         { "type": "field", "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"], "outboundTag": "block" },
         { "type": "field", "inboundTag": ["vless-179-in"], "outboundTag": "direct" },
         { "type": "field", "inboundTag": ["vless-181-in"], "outboundTag": "node-vless-181-out" }
       ]
     }
   }
   ```
2. **编写 `/etc/mini-agent-shell/topology.json`**（只用来映射面板节点 ID 与入站 Tag，也可通过 `"tag"` 字段自定义入站名）：
   ```json
   {
     "nodes": [
       { "node_id": "179", "node_type": "vless", "outbound": { "type": "direct" } },
       {
         "node_id": "181", "node_type": "vless",
         "outbound": {
           "type": "shadowsocks", "server": "198.51.100.10", "server_port": 54444,
           "method": "2022-blake3-aes-128-gcm", "password": "YOUR_SS2022_KEY"
         }
       }
     ]
   }
   ```
3. **启动接管**（加 `-topology-attach`，不覆盖 `/usr/local/etc/xray/config.json`，一个伴生壳进程同时零重启同步所有节点并按入站隔离计费）：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
     | sudo bash -s -- \
     --service-name mini-agent-shell-cf \
     --core xray --core-api 127.0.0.1:10085 \
     --topology /etc/mini-agent-shell/topology.json --topology-attach \
     --panel-url https://panel.example.com --panel-token YOUR_TOKEN
   ```

### 场景 4：从 Xboard 生成官方 `xray` 初始配置（VLESS+REALITY / ML-KEM-768）

```bash
mini-agent-shell xboard-generate-config \
  --core xray --panel-url https://panel.example.com --panel-token YOUR_TOKEN \
  --panel-node-id 12 --out /usr/local/etc/xray/config.json
```

---

## 快速上手 2：官方 `sing-box`（VLESS / 套 CF / Hysteria2 / AnyTLS）

### 场景 1：Attach 接管宿主机官方 `sing-box`

直接指向现有 `/etc/sing-box/config.json`（完整保留既有 `tls`/`reality`/`transport`/`sniff`/`dns` 配置）：

```bash
/usr/local/bin/mini-agent-shell \
  -core singbox \
  -core-bin /usr/bin/sing-box \
  -config /etc/sing-box/config.json \
  -node-rate-mbps 500 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 21
```

- **默认零丢账精准计费**：官方 Release 版 `sing-box` 默认不含 `with_v2ray_api` 且 Clash API `/connections` 无用户字段，启动时会自动开启本地 SOCKS5 Per-UUID 出口透传（`auth_user` 路由），`SIGHUP` 重载 0 丢账，同时获得单用户实时限速、删人秒踢与 `-upstream` 链式出站。
- **严格保留安全拒绝规则并防绕过计费**：注入规则自动排在既有 `sniff`/`resolve`/`hijack-dns`/`reject`/`block` 之后；若原配置把自定义转发规则（如 `domain_suffix -> warp`）写在了 `reject` **之前**，启动时会直接报错提示调换顺序，杜绝部分流量绕过计费中枢。
- **权限保持、单实例校验重载与自动回滚**：每次更新先跑 `sing-box check -c <tmp>`，再**保留原文件权限与 Unix UID/GID** 原子替换（非 root 环境下若受限权限 `0640`/`0600` 无法保住属主/属组可读性会明确拒绝更新），并通过校验默认 `sing-box.service` 的 `MainPID` `/proc/<pid>/cmdline`（或 `SINGBOX_SERVICE`/`SINGBOX_PID_FILE`/`SINGBOX_RELOAD_CMD`）精准重载单个实例；重载失败自动原子回滚旧配置；退出时自动卸载动态规则不留黑洞。

### 场景 2：单实例双协议（VLESS-REALITY + Hysteria2）与 AnyTLS

```bash
# 双协议生成（--node-mode both）或 AnyTLS 生成（--node-mode anytls，自动解析 padding_scheme）
mini-agent-shell xboard-generate-config \
  --core singbox --node-mode anytls \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN \
  --panel-node-id 41 --out /etc/sing-box/anytls.json

mini-agent-shell \
  -core singbox -config /etc/sing-box/anytls.json \
  -exec-start "/usr/bin/sing-box run -c /etc/sing-box/anytls.json" \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN \
  -panel-node-id 41 -panel-node-type anytls
```

---

## 快速上手 3：独立官方 `hysteria` (Hysteria 2 · 零重启 + 原生踢人)

### 场景 1：Attach 接管宿主机官方 `hysteria-server`

宿主机 `/etc/hysteria/config.yaml`（或 `.json`）需开启 `auth.type: http`（固定非 `:0` 端口）与 `trafficStats`：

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
/usr/local/bin/mini-agent-shell \
  -core hysteria \
  -config /etc/hysteria/config.yaml \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 22
```

- **严格凭据鉴权 + Attach 校验**：仅接受真实用户 UUID/密码（拒绝数字 ID/用户名/跨用户伪造标签）；校验固定回调端口、SOCKS5 凭据与 `acl.inline`（含流式数组）/`acl.file`，感知 Hysteria v2.14+ `acl.rules`/`acl.rulesFile` 不假阳性宣称已静态校验（分容器等特殊场景可设 `HYSTERIA_TRUST_EXTERNAL_AUTH=1`）。
- **代次版本化踢人、凭据轮换与崩溃对账**：删人或轮换 UUID/密码时均触发代次版本化 `POST /kick` 重试队列（改备注名 `Name` 不会误踢，轮换时只封旧凭据不锁新凭据）；进程冷启动首次同步自动拉取 `GET /online` 补踢残留的已删账号会话。
- **托管 JSON 自动回滚**：配合 `-exec-start` 与 JSON 配置注入节点限速/链式出口时，保留既有出站、原文件权限/归属及所有 `reject(...)` 安全规则；若拉起进程或 `GET /traffic` 探测失败，自动原子回滚原配置。

---

## 快速上手 4：官方 `mita` (Mieru)

```bash
# 纯 Attach（不传 -config，自动 mita describe config 读取现网配置并零停机热同步用户）
/usr/local/bin/mini-agent-shell \
  -core mita -core-bin /usr/bin/mita \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31

# 开启节点限速 + 链式上游（原版官方 mita 免补丁可用）
/usr/local/bin/mini-agent-shell \
  -core mita -node-rate-mbps 500 -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31

# 应用 6 行补丁 patches/mita-egress-user-passthrough.patch 后开启 Per-UUID 全能模式
/usr/local/bin/mini-agent-shell \
  -core mita -egress-user-passthrough -node-rate-mbps 500 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31
```

---

## 本地只读监控接口与日常运维

```bash
# 健康检查
curl --unix-socket /run/mini-agent-shell-xray/stats.sock http://localhost/health
# 查询累积流量（{ "<inboundTag>": { "<panel_uid>": [<up_bytes>, <down_bytes>] } }）
curl --unix-socket /run/mini-agent-shell-xray/stats.sock http://localhost/stats
# 查询未上报增量流量（只读，任何 ?reset=1 请求均返回 403 Forbidden）
curl --unix-socket /run/mini-agent-shell-xray/stats.sock "http://localhost/stats?delta=1"
# 查看实时日志
journalctl -u mini-agent-shell-xray -f
```

---

## 目录与模块职责（Agent 导航地图）

```text
.
├── .github/workflows/
│   ├── ci.yml                # PR / main 自动化验证（vet、-race 测试、纯标准库零 net/http 校验、Linux 双架构构建）
│   └── release.yml           # v* Tag 自动验证并发布 linux/amd64、linux/arm64 静态二进制与 SHA256SUMS.txt
├── cmd/mini-agent-shell/
│   ├── main.go               # CLI 入口、-core 适配器选择、-topology-attach、只读 /stats、SOCKS5 出口中枢与内存护栏
│   ├── stats_test.go         # 本地 /stats 只读护栏测试（拒绝 ?reset=1 返回 403）
│   ├── topology_panel.go     # 多节点 topology 面板协调器
│   └── runtime_debug.go      # 可选 CSV 运行时/cgroup 内存诊断采样
├── adapter/                  # 【外部官方二进制伴生适配器】
│   ├── xray/                 # 官方 xray 适配器（gRPC CLI 热发现/热同步/statsquery/免补丁 Per-UUID）
│   ├── singbox/              # 官方 sing-box 适配器（VLESS/HY2/AnyTLS、安全路由护栏、事务替换与回滚、MainPID 重载）
│   ├── hysteria/             # 独立官方 Hysteria 2 适配器（Keep-Alive HTTP 回调、/traffic、/online 对账、代次 /kick）
│   └── mita/                 # 官方 mita (Mieru) 适配器（describe/replace/reload 热同步、metrics 增量与 $USER 注入）
├── egress/
│   ├── socks5.go             # 纯标准库本地 SOCKS5 出口中枢（Linux splice 零拷贝、零分配 UDP、动态 UUID 鉴权/计费/限速/秒踢）
│   └── upstream.go           # 纯标准库直连与链式 SOCKS5 上游拨号/UDP 帧透传中继
├── core/
│   ├── engine.go / registry.go / ir.go / xboard.go
│   ├── user_delta.go         # 认证增量对比 UserChanges（跳过仅限速变更）
│   ├── user_manager.go       # 严格凭据认证 AuthenticateCredential() / ResolveUser() 与双层双向令牌桶
│   ├── checkpoint.go         # 可选原子持久化未上报流量检查点（-state-file，损坏自动备份 .corrupt）
│   └── atomicfile.go         # 跨平台原子文件替换（保留权限与 Unix UID/GID，受限模式丢可读性时拒绝替换）
├── counter/                  # 纯标准库 atomic.Int64 账本（ReadFrom splice 透传）与纳秒令牌桶/连接追踪
├── panelapi/                 # 纯标准库零 net/http HTTP/1.1 面板客户端、Topology 解析与串行同步器 Syncer
├── patches/                  # 可选单规则 O(1) $USER 透传最小补丁（mita 6 行 / xray 9 行）
└── scripts/
    ├── install.sh            # Linux systemd 一键安装 / 升级 / 卸载脚本（SHA256 校验 + 源码回退）
    └── build.sh              # 纯标准库本地与交叉编译构建脚本
```

---

## 扩展指南：新增其他官方内核适配器

1. 新建包 `adapter/<name>/`，实现 [`core.Driver`](core/engine.go) 与 [`core.Engine`](core/engine.go)。
2. 在包 `init()` 中调用 `core.RegisterDriver(NewDriver(), aliases...)`。
3. 在 [`cmd/mini-agent-shell/main.go`](cmd/mini-agent-shell/main.go) 添加 `_ "mini-agent-shell/adapter/<name>"` 即可通过 `-core <name>` 运行时切换。

---

## 内存与依赖红线（二次开发必读）

1. **零第三方依赖与零 `net/http`**：[`go.mod`](go.mod) 不引入任何代理内核源码或外部库；面板通信走 [`panelapi/minhttp.go`](panelapi/minhttp.go)，本地 `/stats` 与 Hysteria 回调均走手写极简 HTTP/1.1 解析器。
2. **数据面零拷贝或池化缓冲**：[`egress/socks5.go`](egress/socks5.go) Linux 无限速路径走 `splice(2)`，限速走 16KB `sync.Pool`；UDP 走池化原地编码，禁止热路径每包 `make([]byte, ...)`。
3. **无变更 0 子进程调用**：必须用 [`core.UserChanges`](core/user_delta.go) 跳过仅限速变更与无变更同步。
4. **启动基线去重与重启归零保护**：累计型指标采集必须在 `Start()` 时 `Seed` 基线并处理 `cur < prev` 归零。
5. **运行时内存护栏**：默认 `-procs 1`、`-mem-limit-mb 32`、`-gc-percent 50` 及启动后 `debug.FreeOSMemory()`。

---

## 命令行参数一览

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-core` | `mita` | 外部官方二进制适配器（`xray`、`singbox`、`hysteria`、`mita` 及其常见别名） |
| `-core-bin` | `""` | 宿主机官方二进制路径（留空用适配器默认名） |
| `-core-api` | `""` | 外部内核控制面 API 地址（`xray` 默认 `127.0.0.1:10085`，`hysteria` 默认 `127.0.0.1:9999`） |
| `-exec-start` | `""` | 可选托管启动命令（Attach 模式下留空，由宿主机 `systemd` 管理官方内核） |
| `-config` | `""` | 可选基础配置文件路径（`xray`/`mita` 留空读取现网运行态；`singbox` 留空默认 `/etc/sing-box/config.json`；`hysteria` Attach 模式必填以校验鉴权） |
| `-inbound-tag` | `""` | 可选流量归属入站 Tag 过滤/覆盖 |
| `-topology` | `""` | 多节点拓扑 JSON 路径 |
| `-topology-attach` | `false` | 多节点 Attach 模式：仅用 `-topology` 映射面板节点与现网入站 Tag，不覆盖宿主机已有配置（适合套 CF 多节点接管） |
| `-egress-listen` | `""` | 本地 SOCKS5 出口中枢监听地址（需要出口中枢时默认自动启用 `127.0.0.1:0`） |
| `-upstream` | `""` | 出口上游：`""`/`direct` 直连，或 `socks5://[user:pass@]host:port`（`socks5h://`）链式多跳（TCP + UDP） |
| `-egress-user-passthrough` | `false` | 开启出口中枢 Per-UUID 模式（按 UUID 鉴权/计费/单用户限速/秒踢；`xray`/`singbox` 免补丁原生支持，`mita` 注入 `$USER`） |
| `-api` | `unix:/tmp/mini-agent-shell.sock` | 只读本地 `/stats` 与 `/health` 监听地址（支持 `unix:/path` 或 `127.0.0.1:port`，留空禁用；拒绝 `?reset=1`） |
| `-state-file` | `""`（默认关闭） | 可选：未上报增量流量原子持久化检查点路径（默认保持无状态以防 Xboard 非幂等重发；按需指定如 `/var/lib/mini-agent-shell/state.json`） |
| `-users` | `""` | 本地静态用户 JSON 文件路径（无面板调试用） |
| `-panel-url` / `-panel-token` | `""` | Xboard / UniProxy 面板地址与节点 Token |
| `-panel-node-id` / `-panel-node-type` | `""` / 跟随适配器 | 面板节点 ID 与节点类型 |
| `-panel-every` | `1m` | 面板用户同步与增量流量上报间隔 |
| `-node-rate-mbps` | `0` | 节点级双向共享限速（Mbps，`0` 禁用） |
| `-procs` / `-mem-limit-mb` / `-gc-percent` | `1` / `32` / `50` | 运行时并发线程与内存护栏 |
| `-scavenge-every` | `0` | 定时归还空闲物理页给 OS 的周期（如 `30s`，`0` 禁用） |
| `-debug-runtime-log` / `-debug-runtime-every` | `""` / `1s` | 可选运行时与 cgroup 内存 CSV 诊断采样 |

---

## 测试验证

```bash
go vet ./...
go test -race -count=1 -v ./...
./scripts/build.sh local
```
