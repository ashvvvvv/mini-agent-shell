# mini-agent-shell

**纯 Go 标准库（零第三方依赖、零 `net/http`）、超低内存的外置代理内核伴生壳（External Core Sidecar Shell）。**

本项目遵循一条非常克制的工程原则：**先在宿主机安装原版官方代理内核，再运行这个 ~6 MB（实测常驻内存 ~11–13 MB）的单文件伴生壳去 Attach 接管**——不内嵌、不捆绑、不魔改任何代理内核源码，直接为宿主机现网运行的 **`xray`**、**`sing-box`**、**`hysteria` (Hysteria 2)** 与 **`mita` (Mieru)** 补齐 Xboard / UniProxy 面板对接、精准流量计费、双层双向限速、删人秒踢与链式多跳出站能力。

> **为什么做外置伴生壳，而不是把内核代码编进一个大一统二进制？**
> 1. **极低内存与二进制体积**：零第三方依赖、零 `net/http` HTTP/2 包袱，静态二进制仅 ~6.15 MB，运行常驻内存 ~11–13 MB，适配 256MB–512MB 低配小鸡。
> 2. **官方内核零成本跟进升级**：宿主机 `xray`/`sing-box`/`hysteria`/`mita` 直接用官方 Release 二进制，随时随地升级最新版（如 Xray 后量子 VLESS Encryption `mlkem768x25519plus`、sing-box AnyTLS、Hysteria 2.14+），无需重编伴生壳。
> 3. **故障隔离与不断流**：重启或升级 `mini-agent-shell` 不会杀死由 `systemd` 托管的官方内核进程，在线用户的存量连接完全不断。

---

## 目录

- [四大官方内核能力速查](#四大官方内核能力速查)
- [一、快速上手（怎么用）](#一快速上手怎么用)
  - [1.1 Linux 一键安装、升级与卸载](#11-linux-一键安装升级与卸载)
  - [1.2 手动源码编译与检查适配器](#12-手动源码编译与检查适配器)
  - [1.3 官方 xray 部署指南（单节点 / Per-UUID / 套 CF / 多节点分流）](#13-官方-xray-部署指南单节点--per-uuid--套-cf--多节点分流)
  - [1.4 官方 sing-box 部署指南（VLESS / 套 CF / HY2 / AnyTLS）](#14-官方-sing-box-部署指南vless--套-cf--hy2--anytls)
  - [1.5 独立官方 hysteria (Hysteria 2) 部署指南](#15-独立官方-hysteria-hysteria-2-部署指南)
  - [1.6 官方 mita (Mieru) 部署指南](#16-官方-mita-mieru-部署指南)
  - [1.7 本地只读监控与日常排障](#17-本地只读监控与日常排障)
- [二、核心原理剖析（怎么工作的）](#二核心原理剖析怎么工作的)
  - [2.1 整体架构：控制面与数据面解耦](#21-整体架构控制面与数据面解耦)
  - [2.2 为什么零第三方依赖、零 net/http](#22-为什么零第三方依赖零-nethttp)
  - [2.3 出口控制中枢原理：splice(2) 零拷贝、零分配 UDP 与链式出站](#23-出口控制中枢原理splice2-零拷贝零分配-udp-与链式出站)
  - [2.4 流量计费账本、两阶段防丢账与可选检查点](#24-流量计费账本两阶段防丢账与可选检查点)
  - [2.5 双层双向令牌桶限速、零协程秒踢与凭据隔离](#25-双层双向令牌桶限速零协程秒踢与凭据隔离)
  - [2.6 四大内核适配器实现原理与安全护栏](#26-四大内核适配器实现原理与安全护栏)
- [三、二次开发指南](#三二次开发指南)
  - [3.1 代码目录与模块依赖图](#31-代码目录与模块依赖图)
  - [3.2 核心接口契约详解](#32-核心接口契约详解)
  - [3.3 手把手新增一个官方内核适配器](#33-手把手新增一个官方内核适配器)
  - [3.4 扩展自定义面板协议](#34-扩展自定义面板协议)
  - [3.5 依赖、内存与并发红线（CI 强制门禁）](#35-依赖内存与并发红线ci-强制门禁)
  - [3.6 本地开发与测试命令](#36-本地开发与测试命令)
- [四、完整配置参考](#四完整配置参考)
  - [4.1 命令行参数一览](#41-命令行参数一览)
  - [4.2 环境变量一览](#42-环境变量一览)
  - [4.3 topology.json 规范](#43-topologyjson-规范)

---

## 四大官方内核能力速查

| 官方内核 (`-core`) | 支持协议 / 套 Cloudflare | 用户同步机制 | 计费来源 | 单用户限速 & 删人秒踢 | 多节点不同落地出站 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`xray`** | VLESS（含 REALITY / ML-KEM-768 后量子强加密）/ VMess / Trojan / SS / SS2022<br>**原生支持套 CF**（WS / gRPC / HTTPUpgrade / XHTTP + Nginx/Caddy） | gRPC CLI (`adu`/`rmu`)<br>**0 重启、不断流** | 原生 `StatsService` 或本地 SOCKS5 中枢 | 免补丁加 `-egress-user-passthrough` 即支持 | 原生支持（`-topology-attach`） |
| **`singbox`** | VLESS+REALITY / **套 CF WS·gRPC·HTTPUpgrade** / Hysteria2 / AnyTLS（含 `padding_scheme`） / VMess / Trojan / SS / TUIC | `sing-box check` 校验 + 保留权限/UID/GID 原子替换 + 单实例 `reload`（失败自动回滚） | 自动开启本地 SOCKS5 Per-UUID 中枢（`SIGHUP` 零丢账） | 默认开箱即用 | 支持（Topology / 双协议） |
| **`hysteria`** | 独立官方 Hysteria 2（QUIC/UDP） | 纯标准库 Keep-Alive HTTP 回调<br>**0 改配置、0 重启** | 原生 `GET /traffic`（启动基线去重 + 抗重启归零） | 原生 `POST /kick`（代次重试 + 轮换踢旧会话 + `/online` 对账）；单用户限速请用 `singbox` | 节点级限速 / `-upstream` |
| **`mita`** | 官方 Mieru（TCP / UDP） | `mita replace config` + `mita reload`<br>**0 断流** | `mita get metrics` 或本地 SOCKS5 中枢 | 节点限速免补丁；单用户限速需 6 行补丁 | 节点级 `-upstream` 链式出站 |

---

## 一、快速上手（怎么用）

### 1.1 Linux 一键安装、升级与卸载

项目通过 [.github/workflows/release.yml](.github/workflows/release.yml) 在每次打 `v*` 标签时自动发布 `linux/amd64` 与 `linux/arm64` 静态二进制和 `SHA256SUMS.txt`。

[scripts/install.sh](scripts/install.sh) 会自动识别 CPU 架构、下载对应 Release 并强校验 SHA256（若 Release 不可用或传入 `--from-source` 则自动回退使用本机 Go 源码编译），将 `PANEL_TOKEN` 隔离存放在 `0600` 权限的 `/etc/mini-agent-shell/<service>.env` 中，并生成带内存限额与安全加固的 `systemd` 服务：

```bash
# 1. 仅安装 / 更新二进制到 /usr/local/bin/mini-agent-shell
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --binary-only

# 2. 一键接管宿主机官方 xray（单节点 + 免补丁 Per-UUID 限速/秒踢）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core xray --core-api 127.0.0.1:10085 \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN --panel-node-id 12 \
  --egress-user-passthrough

# 3. 一键接管多节点 xray（-topology-attach，保留宿主机现有 config.json，适合 443 SNI 分流或套 CF 多路径）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --service-name mini-agent-shell-multi --core xray --core-api 127.0.0.1:10085 \
  --topology /etc/mini-agent-shell/topology.json --topology-attach \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN

# 4. 一键接管宿主机官方 sing-box（自动放行配置目录 ReadWritePaths 以支持原子替换与回滚）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core singbox --config /etc/sing-box/config.json \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN --panel-node-id 21

# 5. 一键接管宿主机独立官方 hysteria (Hysteria 2)
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- \
  --core hysteria --config /etc/hysteria/config.yaml \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN --panel-node-id 22

# 6. 一键升级二进制并自动重启所有运行中的 mini-agent-shell*.service
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --upgrade

# 7. 一键卸载（加 --purge-binary 一并删除二进制）
curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh \
  | sudo bash -s -- --uninstall --service-name mini-agent-shell-xray --purge-binary
```

### 1.2 手动源码编译与检查适配器

```bash
git clone https://github.com/ashvvvvv/mini-agent-shell.git && cd mini-agent-shell
./scripts/build.sh local      # 编译当前平台二进制
./scripts/build.sh linux      # 交叉编译 linux/amd64 与 linux/arm64 到 build/

./mini-agent-shell adapters                # 查看已注册适配器列表
./mini-agent-shell capabilities -core xray # 查看适配器能力声明 JSON
```

### 1.3 官方 `xray` 部署指南（单节点 / Per-UUID / 套 CF / 多节点分流）

#### 前置条件（宿主机 `/usr/local/etc/xray/config.json`）

只需确保宿主机 `xray` 已开启本地 API 与用户统计（Xray v24+ 支持直接写 `api.listen`，无需再配 `dokodemo-door`）：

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

#### 场景 A：单节点纯 Attach（支持 REALITY / 后量子 ML-KEM-768 / 套 CF WS·XHTTP·gRPC）

外壳会自动通过 `xray api lsi` 发现现网入站（支持自定义 Tag、Unix Socket、WS/gRPC/HTTPUpgrade/XHTTP），并结合面板 `UniProxy/config` 自动解析正确的 VLESS `flow`（REALITY 含 `mlkem768x25519plus` 自动匹配 `xtls-rprx-vision`，套 CF WS/XHTTP/gRPC 自动置空，同时自愈存量用户的 `flow` 漂移）：

```bash
/usr/local/bin/mini-agent-shell \
  -core xray -core-bin /usr/local/bin/xray -core-api 127.0.0.1:10085 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 12
# 面板节点若为 vmess / trojan，额外指定 -panel-node-type vmess 或 trojan
```

#### 场景 B：原版 `xray` 免补丁开启 Per-UUID 限速 + 删人秒踢 + 链式出站

无需修改或重编 `xray`，加 `-egress-user-passthrough` 即可通过 `xray api ado`/`adrules` 批量热注入按用户 SOCKS5 出站与路由规则，并在退出时自动 `rmrules`/`rmo` 卸载恢复默认出站：

```bash
/usr/local/bin/mini-agent-shell \
  -core xray -core-api 127.0.0.1:10085 \
  -egress-user-passthrough -node-rate-mbps 500 \
  -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 12
```

> **路由顺序注意**：`xray api adrules -append` 会把动态规则追加到现有 `routing.rules` 末尾（天然保留原有私网 `block` 规则）。因此使用出口中枢时，原配置里不要放置无条件全匹配 `inboundTag -> direct` 的规则，直接把 `direct` 放在 `outbounds[0]` 作默认出口即可。超大用户数节点也可选用 9 行补丁 [`patches/xray-socks-user-passthrough.patch`](patches/xray-socks-user-passthrough.patch) 配合 `XRAY_EGRESS_DOLLAR_USER=1` 压缩为单条 O(1) 规则。

#### 场景 C：单机多节点独立落地出站（`-topology-attach`，如 443 SNI 分流或套 CF 多路径）

适用于一台机器同时承载多个 Xboard 节点（例如节点 21 本机直连、节点 22 中转落地 A、节点 23 中转落地 B），共享 443 端口（Nginx 反代多条 CF WS 路径，或 Xray `dokodemo-door` 按 TLS SNI 无感分流到多个本地 REALITY 入站）：

1. 在宿主机 `/usr/local/etc/xray/config.json` 中为每个节点建一个入站，Tag 命名为 `vless-<node_id>-in`（或在 `topology.json` 中用 `"tag"` 字段指定任意自定义入站名），并在 `routing.rules` 里按 `inboundTag` 指向各自的出站（`direct` / SS2022 落地等）。
2. 编写 `/etc/mini-agent-shell/topology.json`：
   ```json
   {
     "nodes": [
       { "node_id": "21", "node_type": "vless", "outbound": { "type": "direct" } },
       {
         "node_id": "22", "node_type": "vless",
         "outbound": {
           "type": "shadowsocks", "server": "198.51.100.10", "server_port": 8388,
           "method": "2022-blake3-aes-128-gcm", "password": "YOUR_SS2022_KEY"
         }
       }
     ]
   }
   ```
3. 启动时传 `-topology /etc/mini-agent-shell/topology.json -topology-attach`（**不覆盖**宿主机 `config.json`，一个伴生壳进程同时零重启同步全部入站并按 `<tag>|<uuid>` 独立计费上报各节点）。

#### 场景 D：从 Xboard 一键生成官方 `xray` 初始配置

```bash
mini-agent-shell xboard-generate-config \
  --core xray --panel-url https://panel.example.com --panel-token YOUR_TOKEN \
  --panel-node-id 12 --out /usr/local/etc/xray/config.json
```

### 1.4 官方 `sing-box` 部署指南（VLESS / 套 CF / HY2 / AnyTLS）

```bash
# Attach 接管宿主机现网 /etc/sing-box/config.json（完整保留 tls/reality/transport/sniff/dns）
/usr/local/bin/mini-agent-shell \
  -core singbox -core-bin /usr/bin/sing-box -config /etc/sing-box/config.json \
  -node-rate-mbps 500 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 21

# 从 Xboard 生成 AnyTLS（含 padding_scheme）或双协议（--node-mode both）配置
mini-agent-shell xboard-generate-config \
  --core singbox --node-mode anytls \
  --panel-url https://panel.example.com --panel-token YOUR_TOKEN \
  --panel-node-id 41 --out /etc/sing-box/anytls.json
```

- **默认自动开启 Per-UUID 精准计费**：官方 Release 版 `sing-box` 不含 `with_v2ray_api` 且 Clash API `/connections` 无用户身份字段，因此启动时默认启用本地 SOCKS5 出口中枢按 `auth_user` 计费（`SIGHUP` 重载 0 丢账），除非显式设置 `SINGBOX_ALLOW_UNACCOUNTED=1`。
- **安全路由护栏**：既有 `sniff`/`resolve`/`hijack-dns`/`reject`/`block` 始终排在注入出口规则之前；若原有配置把自定义转发规则写在了 `reject` 前面（会导致部分流量绕过计费），启动时会直接报错拒绝接管，调换顺序将 `reject` 放前面即可。
- **权限与单实例重载**：原子替换时自动保留原文件权限和 Unix `UID/GID`（不锁死非 root 的 `sing-box` 服务用户）；未显式指定 `SINGBOX_SERVICE` 时会校验默认 `sing-box.service` 的 `MainPID` `/proc/<pid>/cmdline` 与 `-config` 一致后再重载，失败则自动原子回滚旧配置。

### 1.5 独立官方 `hysteria` (Hysteria 2) 部署指南

宿主机 `/etc/hysteria/config.yaml`（或 `.json`）需开启 `auth.type: http`（固定非 `:0` 回环端口）与 `trafficStats`：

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
  -core hysteria -config /etc/hysteria/config.yaml \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 22
```

- 托管 JSON 模式（配合 `-exec-start`）可安全合并既有出站与 `reject(...)` ACL 规则，拉起进程或 `GET /traffic` 探测失败时自动原子回滚原配置（若配置引用了 `acl.file` 或 Hysteria v2.14+ `acl.rules`/`acl.rulesFile` 则明确拒绝自动覆写）。
- Attach 模式下支持读取常规 `acl.inline`（含流式数组）及外部 `acl.file` 验证 SOCKS5 出口路由；分容器无法挂载 `-config` 或使用 v2.14+ `acl.rules` 时，可在人工确认配置后通过 `HYSTERIA_TRUST_EXTERNAL_AUTH=1` 放行。

### 1.6 官方 `mita` (Mieru) 部署指南

```bash
# 纯 Attach（自动执行 mita describe config 读取现网配置，用户变动时热重载 0 断流）
/usr/local/bin/mini-agent-shell \
  -core mita -core-bin /usr/bin/mita \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31

# 开启节点限速 + 链式上游（原版官方 mita 免补丁可用）
/usr/local/bin/mini-agent-shell \
  -core mita -node-rate-mbps 500 -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31

# 应用 6 行补丁 patches/mita-egress-user-passthrough.patch 后解锁 Per-UUID 全能模式
/usr/local/bin/mini-agent-shell \
  -core mita -egress-user-passthrough -node-rate-mbps 500 \
  -panel-url https://panel.example.com -panel-token YOUR_TOKEN -panel-node-id 31
```

### 1.7 本地只读监控与日常排障

```bash
# 健康检查
curl --unix-socket /run/mini-agent-shell-xray/stats.sock http://localhost/health
# 查询累计流量（格式：{ "<inboundTag>": { "<panel_uid>": [<up_bytes>, <down_bytes>] } }）
curl --unix-socket /run/mini-agent-shell-xray/stats.sock http://localhost/stats
# 查询未上报增量流量（严格只读；任何 ?reset=1 请求均返回 403 Forbidden）
curl --unix-socket /run/mini-agent-shell-xray/stats.sock "http://localhost/stats?delta=1"
# 查看日志与内存占用
journalctl -u mini-agent-shell-xray -f
ps -o pid,rss,vsz,etime,comm -p $(pgrep -f mini-agent-shell)
```

**常见启动报错速查**：

| 报错关键词 | 原因与处理 |
| :--- | :--- |
| `bypass per-UUID egress traffic accounting` | `sing-box` 原配置把 `domain_suffix -> warp` 等转发规则写在了 `reject` 前面；把 `reject` 移到前面即可 |
| `unable to safely reload sing-box instance` | 宿主机有多个 `sing-box` 实例或非标准 unit 名；显式设 `SINGBOX_SERVICE` / `SINGBOX_PID_FILE` / `SINGBOX_RELOAD_CMD` |
| `hysteria trafficStats API ... failed` | Hysteria2 未开启 `trafficStats`、端口不通或 `secret` 不匹配 |
| `port 0 is forbidden in attach mode` | Hysteria2 Attach 配置里 `auth.http.url` 写了 `:0`；改为固定回环端口如 `127.0.0.1:18080` |
| `cannot preserve ownership ... restricted mode` | 非 root 进程试图替换无全局可读位（如 `0640`/`0600`）且无法保住属主/属组的配置文件；调整运行用户或属组 |

---

## 二、核心原理剖析（怎么工作的）

### 2.1 整体架构：控制面与数据面解耦

`mini-agent-shell` 将传统代理后端的职责清晰拆分为**控制面**与**可选数据面出口中枢**两层：

```text
                                ┌──────────────────────────────────────────────────────────┐
                                │                    Xboard / UniProxy                     │
                                │     GET UniProxy/config · GET UniProxy/user · POST push  │
                                └────────────────────────────┬─────────────────────────────┘
                                                             │ panelapi/minhttp.go (纯 stdlib HTTP/1.1)
                                                             ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                     mini-agent-shell (~6.15 MB, RSS ~12 MB)                              │
│                                                                                                          │
│  ┌──────────────────────┐    ┌──────────────────────────┐    ┌────────────────────────────────────────┐  │
│  │   panelapi.Syncer    │───▶│     core.UserManager     │───▶│         core.Engine (Adapter)          │  │
│  │ 周期拉用户 / 上报流量 │    │ · UserChanges 增量对比   │    │  xray / singbox / hysteria / mita      │  │
│  │ flushMu 串行防竞态    │    │ · AuthenticateCredential │    │  · 热同步用户 & 剔除过期会话            │  │
│  └──────────┬───────────┘    │ · 双层双向限速器管理      │    │  · PollStats 采集累计指标增量           │  │
│             │                └─────────────┬────────────┘    └───────────────────┬────────────────────┘  │
│             ▼                              ▼                                     │                       │
│  ┌──────────────────────┐    ┌──────────────────────────┐                        │ 控制面 API / CLI /    │
│  │  core.TrafficHook    │◀──▶│  egress.Server (SOCKS5)  │                        │ 原子配置替换 + 重载   │
│  │ · counter.Traffic-   │    │ · 127.0.0.1 TCP + UDP    │                        │                       │
│  │   Counter 原子账本   │    │ · Linux splice(2) 零拷贝  │                        ▼                       │
│  │ · 可选 checkpoint    │    │ · 零分配 UDP 热路径       │          ┌──────────────────────────────┐     │
│  └──────────────────────┘    │ · direct / socks5 链式   │◀─127.0.0.1│ 宿主机官方内核 (systemd 托管) │     │
│                              └─────────────┬────────────┘  (可选)   │ xray/sing-box/hysteria/mita  │     │
└────────────────────────────────────────────┼───────────────────────┴──────────────▲───────────────┴─────┘
                                             ▼                                      │
                                  直连出网 / 链式上游 SOCKS5                    公网入站流量
                                                                        (直连 REALITY / 套 CF / QUIC)
```

项目支持两种运行时模式，按场景自动匹配：
1. **纯控制面模式**（如 `xray` 多节点独立 SS2022 落地、`hysteria` 默认、`mita` 无 `-node-rate-mbps`/`-upstream`）：数据面完全不经过伴生壳，内核直连各自出站，伴生壳只负责热同步用户、轮询内核 `PollStats` 计费上报和踢人，CPU 几乎为 0。
2. **出口控制中枢模式**（开启 `-egress-user-passthrough`、`-node-rate-mbps` 或 `-upstream`，以及 `singbox` 默认模式）：伴生壳在 `127.0.0.1` 拉起纯标准库 SOCKS5 (TCP+UDP) 服务并注入到官方内核出站，所有用户流量经由内核解密后走回环进入中枢，统一完成动态 UUID 鉴权、按用户精准计费、双层双向实时限速、删人秒踢与链式上游转发。

### 2.2 为什么零第三方依赖、零 `net/http`

Go 标准库 `net/http` 一旦被任意包间接 `import`，会连带拉入完整的 HTTP/2 Server/Client 状态机、HPACK 表和大量全局 init 分配，不仅显著抬高静态二进制体积，还会增加常驻堆内存。本项目坚持全依赖图零 `net/http`（由 CI `go list -deps` 强制门禁）：

- **面板客户端 [`panelapi/minhttp.go`](panelapi/minhttp.go)**：基于 `net.Dialer` + `crypto/tls` + `bufio.Reader` 手写极简 HTTP/1.1 客户端，4KB 读缓冲经 `sync.Pool` 复用，16MB 响应体硬上限防异常响应 OOM，且不静默跟随 3xx 重定向。
- **本地统计 API [`cmd/mini-agent-shell/main.go`](cmd/mini-agent-shell/main.go)**：手写 ~70 行 HTTP/1.1 请求行解析器，支持 Unix Socket（`0600`）与 TCP，严格只读。
- **Hysteria 2 鉴权回调 [`adapter/hysteria/auth_server.go`](adapter/hysteria/auth_server.go)**：手写支持持久 `Keep-Alive` 与 `chunked` 的纯标准库 HTTP/1.1 服务端，毫秒级响应 `POST /auth`。
- **Hysteria 2 YAML 解析 [`adapter/hysteria/config.go`](adapter/hysteria/config.go)**：纯标准库缩进+流式数组子集解析器，零外部 YAML 依赖。

### 2.3 出口控制中枢原理：`splice(2)` 零拷贝、零分配 UDP 与链式出站

实现在 [`egress/socks5.go`](egress/socks5.go) 与 [`egress/upstream.go`](egress/upstream.go)：

1. **TCP 零拷贝快路径与动态限速无感切换**：
   - 每个方向转发前检查 `nodeLim.Active() || userLim.Active()`。
   - **无限速时**：在 Linux 上由 `copyTCPDirection` 通过 `dstTCP.ReadFrom(&io.LimitedReader{R: srcTCP, N: 64KB})` 走 Go 标准库 `TCPConn.ReadFrom` 底层 `splice(2)` 内核态管道直传，并对返回的字节数直接 `atomic.Int64.Add` 计费，数据完全不经过 Go 用户态堆拷贝。
   - **面板动态下发限速时**：当前连接无需断开，下一个 `64KB` 分片循环检测到 `Active() == true` 即自动切换为 `16KB` `sync.Pool` 缓冲 + 令牌桶限速；取消限速后又自动切回 `splice(2)` 零拷贝。
2. **UDP 零堆分配热路径**：
   - `udpBufPool` 预分配 `maxUDPHeaderLen(262) + 65536` 字节切片。
   - 客户端发来的 RFC 1928 UDP 包直接就地解析目标地址、发送净荷；回包直接读到切片偏移 `maxUDPHeaderLen` 之后，**原地向前倒写 SOCKS5 UDP 头**再发回，每包 0 次堆分配。
   - 读写缓冲拉大至 1MB（适配回环突发 QUIC/游戏包），`SetDeadline` 按 5 秒节流刷新减少系统调用，2 分钟空闲自动回收会话。
3. **动态 UUID 与多入站归属**：
   - 开启 `AllowDynamicUsers` 时，RFC 1929 用户名接受活跃用户的 UUID（或 `<inboundTag>|<uuid>` 命名空间格式），密码校验壳子启动时随机生成的 128-bit 共享密钥（`subtle.ConstantTimeCompare` 防时序侧信道）。
   - 解析出真实 `inboundTag` 与面板数字 UID 后，实时查 `UserManager.IsActive()` 拒绝已删除用户，避免等内核重载才生效。
4. **链式多跳上游（`-upstream`）**：
   - 支持 `direct` 或 `socks5://[user:pass@]host:port`（`socks5h://` 远程域名解析）。
   - TCP 走上游 SOCKS5 `CONNECT`，UDP 走上游 SOCKS5 `UDP ASSOCIATE` 并**将客户端 UDP 帧原样透传**（零重编码）。

### 2.4 流量计费账本、两阶段防丢账与可选检查点

实现在 [`counter/counter.go`](counter/counter.go)、[`core/engine.go`](core/engine.go)、[`panelapi/sync.go`](panelapi/sync.go) 与 [`core/checkpoint.go`](core/checkpoint.go)：

1. **四原子计数器防丢账与防并发覆盖**：
   每个 `(inboundTag, panelUID)` 对应一个 `counter.TrafficStorage`，内部仅含 4 个 `atomic.Int64`：
   `UpCounter` / `DownCounter`（单调累计总流量）与 `CommittedUp` / `CommittedDown`（已获面板确认的游标）。
   - `SnapshotDelta()` 读取差值 `delta = Counter - Committed`（**不清空计数器**）；
   - `Panel.PushTraffic(ctx, delta)` 上报面板；
   - 只有面板返回 HTTP 2xx 后才调用 `CommitSnapshot(ackedDelta)` 推进 `Committed` 游标；若面板超时/500，未确认流量自动留在差值中，下一轮合并重试；多节点拓扑部分成功时仅推进已确认入站的游标。
   - 上报期间新到达的流量持续累加到 `Counter`，自然留到下一轮上报，**零锁竞争、零丢字节**。
2. **外部累计型指标采集的基线去重与抗重启归零**：
   `xray` (`statsquery`)、`hysteria` (`GET /traffic`)、`mita` (`get metrics`) 的 `MetricsTracker` 遵循统一状态机：
   - `Start()` 阶段先拉一次当前值 `Seed()` 作为基线，避免把 Attach 之前的历史流量重复计费；
   - 每次 `PollStats()` 计算 `cur - prev` 写入 `TrafficStorage`；若外部内核重启导致 `cur < prev`，自动按 `delta = cur` 结算而不出现负数或卡死；
   - 多入站场景下通过 `<inboundTag>|<uuid>` 隔离同一用户在多个节点上的流量。
3. **可选持久化检查点（`-state-file`）的工程取舍**：
   - **默认关闭**：因为上游 Xboard 标准 `/api/v1/server/UniProxy/push` 接口本身没有客户端幂等批次 ID，若默认强开磁盘落盘，在“面板已入库但返回 200 前伴生壳被杀”的场景下重启重发反而会导致双倍扣费，且会给无状态容器带来不必要的磁盘写入。
   - **按需开启**：传入 `-state-file /var/lib/mini-agent-shell/state.json` 后，周期保存与 `Syncer.flush()` 统一经由 `Syncer.SavePending()` 共用 `flushMu` 串行化（彻底杜绝旧快照覆盖已提交状态），写盘走 `0600` + `fsync` + 原子 `os.Rename`，若启动加载遇到损坏文件则先备份为 `.corrupt` 并记录告警后继续启动不断服。

### 2.5 双层双向令牌桶限速、零协程秒踢与凭据隔离

实现在 [`counter/ratelimit.go`](counter/ratelimit.go) 与 [`core/user_manager.go`](core/user_manager.go)：

1. **上下行独立双桶（`rx` / `tx` 分离）**：
   节点级与单用户级均拆分为独立的 `rx`（读/上行）和 `tx`（写/下行）两个令牌桶（突发窗口 `200ms`，下限 `64KB`），彻底解决单桶模式下满速下载耗尽令牌把上行 TCP ACK 饿死导致的断崖掉速问题。
2. **零协程连接追踪与删人秒踢**：
   `RateLimiter.Track(conn)` 只把 `io.Closer` 注册到当前用户限速器的 `map[io.Closer]struct{}` 中，**不额外起任何监控 goroutine**。当面板删除/封禁该用户时，`UserManager` 摘除其 `limiterPair` 并调用 `Close()`，直接关闭该用户名下全部活跃 TCP 连接与 UDP 会话，实现毫秒级踢断。
3. **严格凭据认证与身份解析分离**：
   - `UserManager.Resolve()`（含数字 ID/UUID/Password/Name）仅用于可信内部账本归属与本地回环透传；
   - `UserManager.AuthenticateCredential()` 仅索引真实的随机 `UUID` 与 `Password`，严格排除可枚举数字 ID 和显示备注名，彻底杜绝类似数字 ID 绕过鉴权的漏洞。

### 2.6 四大内核适配器实现原理与安全护栏

| 适配器 | 控制面协议 / 动作 | 关键设计细节与安全护栏 |
| :--- | :--- | :--- |
| **`adapter/xray`** | `xray api lsi` / `inbounduser` / `adu` / `rmu` / `statsquery` / `ado` / `rmo` / `adrules` / `rmrules` / `lsrules` / `lso` | • 启动时自动合并 `-config`、`lsi` 与面板 `UniProxy/config` 权威解析每个入站的 VLESS `flow`（兼容 REALITY + ML-KEM-768 与套 CF 传输层），并对存量不匹配 `flow` 的用户自动 `rmu`+`adu` 自愈；<br>• 超过 100 用户自动按批（`cliArgBatchSize = 100`）分批调用，防止超长 CLI 参数；<br>• `-egress-user-passthrough` 动态下发 `mini-agent-shell-*` 出站与路由规则，退出时自动清理恢复默认出站。 |
| **`adapter/singbox`** | `sing-box check -c <tmp>` + 原子替换 + 实例级 `reload` | • 默认强制开启 Per-UUID SOCKS5 出口透传实现零丢账计费；<br>• 路由注入点算法严格保留前置 `sniff`/`resolve`/`hijack-dns`/`reject`/`block`，并在启动和注入时校验拒绝位于 `reject` 之前且会绕过计费的转发规则；<br>• 通过 `core.WriteTempFilePreservingMeta` 保留原权限及 Unix `UID/GID`（受限权限 `0640`/`0600` 无法保住属主/属组可读性时明确拒绝更新，不误杀 `0644`）；<br>• 未设 `SINGBOX_SERVICE` 时通过 `systemctl show MainPID` + `/proc/<pid>/cmdline` 校验配置文件路径一致后才重载默认 `sing-box.service`，重载失败自动原子回滚。 |
| **`adapter/hysteria`** | Keep-Alive HTTP/1.1 `/auth` 回调 + `trafficStats` (`GET /traffic` / `GET /online` / `POST /kick`) | • 区分「账号删除」与「凭据轮换（同 ID 换 UUID/密码）」：删人封 ID + 踢人，轮换仅通过 `revokedCreds` 封旧凭据（不锁新凭据）并标记 `isRotate: true` 保证重试不被 `activeIDs` 抹掉，仅改备注 `Name` 不误踢；<br>• 单调代次 `pendingKick` 消除并发清空竞态，进程冷启动首次同步自动拉 `GET /online` 补踢已删账号的存量会话；<br>• Attach 模式强校验固定非 `:0` 回调端口、SOCKS5 凭据与 `acl.inline`/`acl.file`，感知 v2.14+ `acl.rules`/`acl.rulesFile`；托管 JSON 启动或探测失败自动原子回滚。 |
| **`adapter/mita`** | `mita describe config` / `replace config` / `reload` / `stop` / `start` / `get metrics` | • Attach 模式直接读取宿主机现网配置，完整保留原有端口/MTU/混淆设置；<br>• 仅认证凭据变动时触发 `replace config` + `reload`（仅限速变更 0 子进程）；<br>• 检测到 `egress` 变更时执行一次 `stop` + `start` 生效，后续用户变更全走零停机 `reload`。 |

---

## 三、二次开发指南

### 3.1 代码目录与模块依赖图

包依赖严格保持**单向无环**，核心契约与适配器完全解耦：

```text
cmd/mini-agent-shell
  ├──▶ adapter/{xray,singbox,hysteria,mita}  (通过 _ import 在 init() 自注册 Driver)
  ├──▶ egress                                (本地 SOCKS5 出口中枢与上游拨号)
  ├──▶ core                                  (核心接口、注册表、IR、UserManager、TrafficHook、checkpoint、atomicfile)
  └──▶ panelapi                              (纯标准库 HTTP 客户端、Syncer、Topology、NodeConfig)

依赖方向：
  adapter/* ──▶ core ──▶ counter
                 │
                 ▼
              panelapi  (最底层，零依赖内部其他业务包)
```

关键目录与文件索引：

```text
.
├── .github/workflows/
│   ├── ci.yml                # push/PR 自动跑 vet、-race 测试、零第三方依赖/零 net/http 门禁、Linux 双架构构建
│   └── release.yml           # v* Tag 自动验证并发布 linux/amd64、linux/arm64 二进制与 SHA256SUMS.txt
├── cmd/mini-agent-shell/
│   ├── main.go               # CLI 入口、-topology-attach、resolvePanelVLESSFlows、只读 /stats、内存护栏
│   ├── stats_test.go         # /stats 只读与拒绝 ?reset=1 测试
│   ├── topology_panel.go     # 多节点 topology 面板协调器
│   └── runtime_debug.go      # 可选 CSV 运行时/cgroup 内存采样
├── adapter/
│   ├── xray/                 # adapter.go, config.go, metrics.go, runner.go, xray_test.go
│   ├── singbox/              # adapter.go, config.go, runner.go, singbox_test.go
│   ├── hysteria/             # adapter.go, auth_server.go, api_client.go, config.go, hysteria_test.go
│   └── mita/                 # adapter.go, config.go, metrics.go, runner.go, mita_test.go
├── core/
│   ├── engine.go             # Driver / Engine / AttachOptions / EgressEndpoint / TrafficHook
│   ├── registry.go           # 运行时适配器注册表 RegisterDriver / GetDriver / DriverNames
│   ├── ir.go                 # 内核无关的配置中间表示 ConfigIR
│   ├── xboard.go             # Xboard 配置拉取、IR 组装、ECDSA P-256 自签证书生成
│   ├── user_delta.go         # 认证增量对比 UserChanges
│   ├── user_manager.go       # UserManager（AuthenticateCredential / Resolve / 双层双向限速器）
│   ├── checkpoint.go         # 可选原子持久化流量检查点（-state-file）
│   └── atomicfile*.go        # 跨平台原子文件替换（保留权限与 Unix UID/GID）
├── counter/
│   ├── counter.go            # TrafficCounter / TrafficStorage / ConnCounter (ReadFrom splice 透传)
│   └── ratelimit.go          # 纳秒级令牌桶 RateLimiter 与零协程 Track 秒踢
├── egress/
│   ├── socks5.go             # 纯标准库本地 SOCKS5 (TCP + UDP) 出口中枢（含 Linux splice(2) 零拷贝快路径）
│   └── upstream.go           # direct 与 socks5:// 上游拨号及 UDP 帧透传
├── panelapi/
│   ├── minhttp.go            # 纯标准库零 net/http HTTP/1.1 客户端
│   ├── client.go / multi.go / local.go / control_plane.go
│   ├── node_config.go        # Xboard NodeConfig 解析（含 VLESS ML-KEM-768、AnyTLS、Mieru）
│   ├── topology.go           # topology.json 解析与校验
│   └── sync.go               # Syncer（flushMu 串行上报、部分提交与 SavePending）
├── patches/                  # 可选 O(1) $USER 透传最小源码补丁（mita 6 行 / xray 9 行）
└── scripts/
    ├── install.sh            # Linux systemd 一键安装 / 升级 / 卸载脚本
    └── build.sh              # 本地与交叉编译脚本
```

### 3.2 核心接口契约详解

所有外部内核适配器只需要实现 [`core/engine.go`](core/engine.go) 中的两个接口：

```go
type Driver interface {
    Name() string                                                    // 主名，如 "xray"
    DefaultNodeType() string                                         // 默认 Xboard node_type，如 "vless"
    DefaultInboundTag() string                                       // 默认单入站 Tag，如 "vless-in"
    Capabilities() BuildCapabilities                                 // 声明支持的入站/出站/单用户限速能力
    MarshalConfig(ir ConfigIR) ([]byte, error)                       // 可选：把通用 IR 渲染为该内核官方配置
    NewEngine(opts AttachOptions, hook *TrafficHook) (Engine, error) // 创建运行时控制器实例
}

type Engine interface {
    Start() error                                                                                           // 启动接管、发现入站、校验连通性、Seed 统计基线
    Close() error                                                                                           // 优雅退出：卸载动态注入规则；Attach 模式下不杀宿主机内核
    InboundTags() []string                                                                                  // 返回当前纳管的入站 Tag 列表
    ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error // 增量同步用户（仅凭据变化才操作内核）
    PollStats(ctx context.Context) error                                                                    // 拉取内核统计并按增量累加到 hook.Storage；出口中枢直计模式可空实现
}
```

**重要测试架构约定（Runner 注入）**：
像 `adapter/xray/runner.go`、`adapter/singbox/runner.go`、`adapter/mita/runner.go` 一样，**务必把所有 `os/exec` 外部二进制调用抽象成一个极简 `Runner` 接口**，通过 `NewEngineWithRunner(...)` 注入，让单元测试在不依赖宿主机真实代理二进制的情况下即可全覆盖热同步、校验失败、重载失败回滚与统计归零等故障注入场景。

### 3.3 手把手新增一个官方内核适配器

假设你要为某个新官方内核 `foo`（例如 `tuic-server`、`shadowsocks-rust`、`trojan-go` 等）新增伴生适配器，只需 4 步：

1. **创建包 `adapter/foo/`**（推荐拆分 `adapter.go`、`config.go`、`metrics.go`、`runner.go`、`foo_test.go`）：
   ```go
   package foo

   import "mini-agent-shell/core"

   func init() {
       core.RegisterDriver(NewDriver(), "foo-alias")
   }
   ```
2. **实现 `Start()` / `ApplyUsersByInbound()` / `PollStats()` / `Close()`**：
   - `Start()` 必须做连通性/鉴权强校验（不可静默假装接管成功），并在采集累计指标前调用 `tracker.Seed(...)` 避免历史流量重复记账；
   - 若涉及修改宿主机配置文件，务必复用 [`core.WriteTempFilePreservingMeta`](core/atomicfile.go) / [`core.WriteFileWithMeta`](core/atomicfile.go)，先校验配置合法性再原子替换，重载/启动失败必须回滚；
   - `ApplyUsersByInbound()` 必须先用 [`core.UserChanges(old, next)`](core/user_delta.go) 判断认证凭据是否变动，避免无变更或仅改限速时反复重载内核；
   - 若外部客户端直连认证回调（如 Hysteria HTTP Auth），必须调用 `hook.Users().AuthenticateCredential(cred)`，严禁拿 `IsActive()` / `Resolve()` 当密码验证；
   - 若该内核不支持按用户限速，在 `Capabilities()` 中将 `UserRateLimit` 设为 `false`，并在开启 `-egress-user-passthrough` 时明确报错拒绝。
3. **在 [`cmd/mini-agent-shell/main.go`](cmd/mini-agent-shell/main.go) 注册导入**：
   ```go
   _ "mini-agent-shell/adapter/foo"
   ```
4. **编写单元测试（至少覆盖以下 6 类边界）**：
   - 正常 Attach 接管 + 用户增删增量同步 + 仅改限速 0 重载；
   - 累计指标 `Seed` 基线去重 + 增量累加 + 内核重启归零（`cur < prev`）；
   - 配置校验失败不污染现网文件、重载/启动失败自动回滚；
   - 鉴权负向测试（若自建鉴权回调：数字 ID / 备注名 / 错密必须拒绝）；
   - 踢人或管理 API 失败后的重试机制；
   - 退出 `Close()` 清理动态规则且不误杀宿主机独立运行的官方进程。

### 3.4 扩展自定义面板协议

[`panelapi/local.go`](panelapi/local.go) 定义了极简的 `Panel` 接口：

```go
type Panel interface {
    FetchUsers(ctx context.Context) ([]User, error)
    PushTraffic(ctx context.Context, delta map[string]map[string][2]int64) (acked map[string]bool, err error)
}
```

如果要对接非 Xboard 面板（如自有后台、SSPanel、V2Board 魔改版等），只需在 `panelapi/` 中新增实现 `Panel` 接口的客户端（继续复用 [`panelapi/minhttp.go`](panelapi/minhttp.go) 以保持零 `net/http`；如需带 `Idempotency-Key` 的版本化自研控制面协议，也可参考 [`panelapi/control_plane.go`](panelapi/control_plane.go) 中的 `ControlPlaneClient`），并在 `cmd/mini-agent-shell/main.go` 注入给 `panelapi.Syncer`，**无需改动任何 `adapter/*` 与 `egress/*` 代码**。

### 3.5 依赖、内存与并发红线（CI 强制门禁）

任何 PR 或二次开发提交均需通过 [.github/workflows/ci.yml](.github/workflows/ci.yml) 的全部门禁：

1. **零第三方依赖**：`go.mod` 不得引入任何外部模块（`go list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' -deps ./cmd/mini-agent-shell` 必须为空）。
2. **零 `net/http`**：全依赖树（含间接依赖）不得导入 `net/http`（`go list -deps ./cmd/mini-agent-shell | grep -qx 'net/http'` 必须失败）。
3. **零竞态**：全部测试必须通过 `go test -race -count=1 ./...`。
4. **数据面热路径零每包分配**：`egress/` 转发循环禁止每包 `make([]byte, ...)`，必须走 `splice(2)` 或 `sync.Pool`。
5. **跨平台静态编译**：必须通过 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` 与 `arm64` 编译且无需 CGO。

### 3.6 本地开发与测试命令

```bash
# 静态检查（含 Linux 平台条件编译文件如 atomicfile_unix.go）
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...

# 全量单元测试 + 竞态检测
go test -race -count=1 -v ./...

# 校验纯标准库与零 net/http
go list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' -deps ./cmd/mini-agent-shell | grep -v '^mini-agent-shell' || true
go list -deps ./cmd/mini-agent-shell | grep -qx 'net/http' && echo "FAIL: net/http imported" || echo "OK: zero net/http"

# 交叉编译生产静态二进制
./scripts/build.sh linux
```

---

## 四、完整配置参考

### 4.1 命令行参数一览

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-core` | `mita` | 外部官方内核适配器（`xray`、`singbox`、`hysteria`、`mita` 及别名 `xray-core`/`vless`/`sing-box`/`sb`/`hysteria2`/`hy2`/`mieru`） |
| `-core-bin` | `""` | 宿主机官方二进制路径（留空使用适配器默认命令名） |
| `-core-api` | `""` | 外部内核控制面 API 地址（`xray` 默认 `127.0.0.1:10085`，`hysteria` 默认 `127.0.0.1:9999`） |
| `-exec-start` | `""` | 可选托管启动命令（Attach 模式下留空，由宿主机 `systemd` 管理官方内核） |
| `-config` | `""` | 可选基础配置文件路径（`xray`/`mita` 留空读取现网运行态；`singbox` 留空默认 `/etc/sing-box/config.json`；`hysteria` Attach 模式必填以校验鉴权） |
| `-inbound-tag` | `""` | 可选入站 Tag 过滤/覆盖 |
| `-topology` | `""` | 多节点拓扑 JSON 路径 |
| `-topology-attach` | `false` | 多节点 Attach 模式：仅用 `-topology` 映射面板节点与现网入站 Tag，不覆盖宿主机已有配置 |
| `-cert` / `-key` | `""` | 拓扑自动生成配置模式下的 TLS 证书与私钥路径（留空则在配置文件旁自动生成） |
| `-egress-listen` | `""` | 本地 SOCKS5 出口中枢监听地址（启用出口中枢时默认自动监听 `127.0.0.1:0`） |
| `-upstream` | `""` | 出口上游：`""`/`direct` 直连，或 `socks5://[user:pass@]host:port`（`socks5h://`）链式多跳（TCP + UDP） |
| `-egress-user-passthrough` | `false` | 开启出口中枢 Per-UUID 模式：动态 UUID 鉴权、按 UUID 计费、单用户实时双向限速与删人秒踢 |
| `-api` | `unix:/tmp/mini-agent-shell.sock` | 只读本地 `/stats` 与 `/health` 监听地址（支持 `unix:/path` 或 `127.0.0.1:port`，留空禁用；拒绝 `?reset=1`） |
| `-state-file` | `""`（默认关闭） | 可选：未上报增量流量原子持久化检查点路径（默认无状态；按需指定如 `/var/lib/mini-agent-shell/state.json`） |
| `-users` | `""` | 本地静态用户 JSON 文件路径（无面板模式调试用） |
| `-panel-url` / `-panel-token` | `""` | Xboard / UniProxy 面板地址与节点通信 Token |
| `-panel-node-id` / `-panel-node-type` | `""` / 跟随适配器 | 面板节点 ID 与节点类型 |
| `-panel-hy2-node-id` / `-panel-hy2-node-type` | `""` / `hysteria` | 双节点模式下的第二个 HY2 节点 ID 与类型 |
| `-panel-every` | `1m` | 面板用户同步与增量流量上报周期 |
| `-node-rate-mbps` | `0` | 节点级双向共享限速（Mbps，经本地出口中枢生效；`0` 禁用） |
| `-hy2-up-mbps` / `-hy2-down-mbps` | `0` | 可选 Hysteria2 服务端带宽覆盖（Mbps） |
| `-hy2-ignore-client-bandwidth` | `false` | 可选 Hysteria2 忽略客户端声明带宽 |
| `-hy2-brutal-debug` | `false` | 可选开启 Hysteria2 Brutal 拥塞控制调试日志 |
| `-procs` / `-mem-limit-mb` / `-gc-percent` | `1` / `32` / `50` | Go 运行时并发上限、软内存上限（MiB）与 GC 触发比例 |
| `-scavenge-every` | `0` | 定时调用 `debug.FreeOSMemory()` 归还空闲物理页给 OS 的周期（如 `30s`，`0` 禁用） |
| `-debug-runtime-log` / `-debug-runtime-every` | `""` / `1s` | 可选运行时与 cgroup 内存 CSV 诊断采样 |

### 4.2 环境变量一览

| 环境变量 | 适用范围 | 说明 |
| :--- | :--- | :--- |
| `XRAY_EGRESS_DOLLAR_USER` | `xray` | 设为 `1` 时启用单规则 O(1) `$USER` 透传模式（需配合 9 行补丁 [`patches/xray-socks-user-passthrough.patch`](patches/xray-socks-user-passthrough.patch)） |
| `SINGBOX_SERVICE` | `singbox` | 显式指定要 `systemctl reload` 的 systemd 单元名（跳过默认 `sing-box.service` 的 `MainPID` 探测） |
| `SINGBOX_PID_FILE` | `singbox` | 显式指定向某个 PID 文件中的进程发 `SIGHUP` 重载 |
| `SINGBOX_RELOAD_CMD` | `singbox` | 最高优先级自定义重载命令（覆盖 PID 文件与 systemd） |
| `SINGBOX_ALLOW_UNACCOUNTED` | `singbox` | 设为 `1` 时允许关闭默认强制的 Per-UUID SOCKS5 计费中枢（仅同步用户、不计费） |
| `HYSTERIA_AUTH_LISTEN` | `hysteria` | 覆盖本地 HTTP 鉴权回调监听地址（Attach 模式下须与配置中 `auth.http.url` 一致） |
| `HYSTERIA_API_SECRET` | `hysteria` | 覆盖 `trafficStats.secret` |
| `HYSTERIA_TRUST_EXTERNAL_AUTH` | `hysteria` | 设为 `1` 时跳过 Attach 模式静态 `-config` 鉴权与 ACL 校验（适合分容器或 Hysteria v2.14+ `acl.rules` 人工确认场景） |
| `GOMAXPROCS` / `GOMEMLIMIT` / `GOGC` | 全局 | 若已在外部环境中显式设置，将优先于对应 CLI 参数生效 |

### 4.3 `topology.json` 规范

参考仓库根目录 [`topology.example.json`](topology.example.json)：

```json
{
  "nodes": [
    {
      "node_id": "21",
      "node_type": "vless",
      "tag": "vless-21-in",
      "outbound": { "type": "direct" }
    },
    {
      "node_id": "22",
      "node_type": "vless",
      "outbound": {
        "type": "shadowsocks",
        "server": "198.51.100.10",
        "server_port": 8388,
        "method": "2022-blake3-aes-128-gcm",
        "password": "YOUR_SS2022_KEY"
      }
    }
  ]
}
```

- `node_type` 支持 `vless`、`hysteria`、`anytls`、`mieru`。
- `tag` 可选：省略时默认按 `<protocol>-<node_id>-in` 生成（如 `vless-21-in`、`hy2-22-in`）；在 `-topology-attach` 模式下，只要与宿主机内核里的真实入站 Tag 一致即可精准对应用户同步与分节点流量上报。
- `outbound.type` 支持 `direct` 或 `shadowsocks`（含 Shadowsocks 2022）。
