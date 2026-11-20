# mini-agent-shell

**纯 Go 标准库（零第三方依赖、零 `net/http`）、超低内存的外置节点伴生壳（External Core Sidecar Shell）。**

本项目采用 **`流量 -> 官方入站内核 -> 伴生壳（本地 SOCKS5 出口中枢）-> 直连或链式上游`** 架构，**不内嵌、不捆绑任何代理内核源码**。目前已内置四大主流官方二进制适配器——**`mita` (Mieru)**、**`xray` (Xray-core)**、**`singbox` (sing-box，含 VLESS / Hysteria2 / AnyTLS)** 与 **`hysteria` (独立官方 Hysteria2)**，安装运行这个 ~6 MB 的单文件伴生壳，即可为其赋予完整的面板对接与流量治理能力：

1. **Xboard / UniProxy 面板对接**：拉取节点配置、周期同步用户表、两阶段防丢账流量上报（`SnapshotDelta -> CommitSnapshot`）；默认保持轻量无状态（不写磁盘），如需在面板长时间断联且进程异常退出后补报未确认增量，可按需开启可选检查点 `-state-file`（注：上游 Xboard 标准 `/api/v1/server/UniProxy/push` 接口本身不含幂等批次 ID，若 HTTP 响应在服务端已落账后断开则重启重发存在 at-least-once 重复记账风险，因此默认关闭）。
2. **不断流用户鉴权同步**：通过 `core.UserChanges` 只在认证凭据变动时触发内核热重载（如官方 `mita replace config` + `mita reload`、官方 `xray api adu`/`rmu`、或官方 `sing-box check` 校验 + 原子替换 + `SIGHUP`/`systemctl reload`），无变更或仅改限速时 **0 子进程调用、0 断流**。
3. **高性能出口控制中枢（`egress/socks5` + `egress/upstream`）**：
   - **TCP Linux `splice(2)` 零拷贝快路径**：无活跃限速时通过内核 `splice(2)` 零拷贝直通；一旦限速动态开启，自动无缝切换为 16KB 池化令牌桶限速转发，**不中断已建立连接**。
   - **UDP 零堆分配热路径**：IPv4/IPv6 包就地解析、原地倒写 RFC 1928 头（零 per-packet 堆分配）、5 秒节流 deadline 刷新、1MB 回环收发缓冲，适用于高并发游戏/QUIC/音视频。
   - **链式多跳出站（`-upstream`）**：原生支持 `direct` 与 `socks5://[user:pass@]host:port`（同时覆盖 TCP `CONNECT` 与 UDP `UDP ASSOCIATE`，UDP 帧原样透传零重编码），支持中转机将本地出口接入任意出站隧道/落地节点。
4. **双模式按 UUID 统计、限速与踢人**：
   - **原版官方内核模式**：
     - **`xray`**：通过内置 gRPC CLI (`xray api lsi/inbounduser/adu/rmu/statsquery/ado/adrules/rmrules/rmo`) 零停机热接管、热退出；**免打补丁即可直接开启 `-egress-user-passthrough`**（动态批量下发按用户 SOCKS5 出站与路由规则），为原版 `xray` 解锁单用户实时限速、删用户秒踢存量 TCP/UDP 连接与链式出站。
     - **`singbox`**：同时支持 **VLESS + REALITY、Hysteria2、AnyTLS（含 `padding_scheme`）** 以及 VMess/Trojan/SS/TUIC 多协议与 Topology；启动时**自动开启免补丁 Per-UUID 出口透传**（原生 `auth_user` 路由 + 按用户 SOCKS5 出站，严格保留原有 `ip_is_private`/`reject`/`block` 安全拒绝规则优先级，并**拒绝存在前置转发规则绕过计费的不安全配置**），支持保留原文件权限与 Unix UID/GID 的事务性配置替换（重载失败自动回滚）与单实例 `MainPID`/`cmdline` 校验重载。
     - **`hysteria`（独立官方 Hysteria2）**：通过纯标准库 HTTP/1.1 Keep-Alive 实时凭据鉴权回调（仅校验真实 UUID/密码，绝不接受可枚举数字 ID 或用户名；Attach 模式强校验 `-config`、固定非 `:0` 回调端口及完整 SOCKS5 凭据与 ACL）+ 强校验 `trafficStats` API（`GET /traffic` 精准按用户计费 + 代次版本化 `POST /kick` 重试队列 + 启动/崩溃恢复 `GET /online` 存量会话对账），**用户增删 0 重启、0 改配置**，托管 JSON 模式下保留权限与归属安全合并既有 `reject(...)` ACL，启动或探测失败自动原子回滚原配置。
     - **`mita`**：通过 `mita describe config`/`replace config`/`reload` 零停机热更新用户，`mita get metrics` 采集按 UUID 精准流量，`-node-rate-mbps` 与 `-upstream` 开箱即用。
   - **单规则 O(1) `$USER` 透传模式**：`mita` 配合 6 行 [`patches/mita-egress-user-passthrough.patch`](patches/mita-egress-user-passthrough.patch) 解锁 `-egress-user-passthrough`；超大用户数 `xray` 节点也可选用 9 行 [`patches/xray-socks-user-passthrough.patch`](patches/xray-socks-user-passthrough.patch) 配合 `XRAY_EGRESS_DOLLAR_USER=1` 将出站路由压缩为单条规则。

---

## 数据面架构

```text
                       ┌──────────────────────┐        ┌─────────────────────────────────────────┐
客户端 ──(Mieru/原生)──▶│  宿主机官方内核 (mita)  │─127.0.0.1─▶│       mini-agent-shell (出口控制中枢)      │
                       │  公网解密 / 原生指纹     │ (SOCKS5)  │  · 动态 UUID 鉴权 & 删用户秒踢存量连接        │
                       └──────────────────────┘        │  · 节点/单用户双层双向令牌桶限速              │
                                  ▲                    │  · 无活跃限速自动走 Linux splice(2) 零拷贝   │
                         控制面热重载 & 指标采集          │  · 零堆分配 UDP 转发 + 1MB 回环缓冲          │
                                  │                    └────────────────────┬────────────────────┘
                                  │                                         │
                        Xboard / UniProxy 面板               direct 直连  或  -upstream socks5://... (链式多跳)
```

---

## 目录与模块职责（Agent 导航地图）

```text
.
├── cmd/mini-agent-shell/
│   ├── main.go               # CLI 入口、-core 适配器选择、只读本地 /stats、持久化流量检查点、SOCKS5 出口中枢与内存保护
│   ├── stats_test.go         # 本地 /stats 只读护栏测试（拒绝 ?reset=1 返回 403）
│   ├── topology_panel.go     # 多节点 topology 面板协调器
│   └── runtime_debug.go      # 可选 CSV 运行时/cgroup 内存诊断采样
├── adapter/                  # 【外部官方二进制伴生适配器目录】
│   ├── hysteria/             # 独立官方 hysteria (Hysteria 2) 二进制适配器（实时 HTTP 鉴权回调 + /traffic + /kick，零重启）
│   │   ├── adapter.go        # 实现 core.Driver 与 core.Engine，init() 自动注册 "hysteria"（别名 "hysteria2"/"hy2"）
│   │   ├── auth_server.go    # 纯标准库零 net/http Keep-Alive HTTP/1.1 鉴权回调服务（支持先吊销防重连竞态）
│   │   ├── api_client.go     # 纯标准库 trafficStats API 客户端（GET /traffic + POST /kick，启动基线去重与抗重启归零）
│   │   ├── config.go         # ConfigIR -> Hysteria2 JSON、纯标准库 JSON/YAML 配置解析与 socks5 出口/ACL 注入
│   │   └── hysteria_test.go  # 真实回环 Keep-Alive 鉴权、YAML 解析、基线增量、重启归零与踢人全链路单元测试
│   ├── mita/                 # 官方 mita (Mieru 服务端) 二进制适配器（Attach 模式为主，支持可选 -exec-start）
│   │   ├── adapter.go        # 实现 core.Driver 与 core.Engine，init() 自动注册 "mita"（别名 "mieru"）
│   │   ├── config.go         # ConfigIR -> mita JSON、实时 mita describe config 接管、egress 代理/$USER 注入与用户映射
│   │   ├── metrics.go        # 解析 mita get metrics JSON -> 单调增量追踪（抗重启归零 + 启动基线去重）
│   │   ├── runner.go         # 可注入的 CLI 执行层（默认 15s 超时 os/exec）
│   │   └── mita_test.go      # 完整 Attach 接管、热重载、指标增量、重启归零、egress 与 $USER 透传单元测试
│   ├── singbox/              # 官方 sing-box (1.11/1.12+) 二进制适配器（支持 VLESS+REALITY / Hysteria2 / AnyTLS / VMess / Trojan / SS / TUIC）
│   │   ├── adapter.go        # 实现 core.Driver 与 core.Engine，事务性替换+重载失败自动回滚，强制验证 Per-UUID 计费
│   │   ├── config.go         # ConfigIR -> sing-box 1.11+ JSON、保留安全 reject/block 规则优先级的 auth_user 出口注入与卸载
│   │   ├── runner.go         # 单实例精准重载层（SINGBOX_RELOAD_CMD / SINGBOX_PID_FILE / SINGBOX_SERVICE / Linux /proc 配置匹配）
│   │   └── singbox_test.go   # 安全路由优先级、重载失败自动回滚、校验防写坏、热同步、AnyTLS 与双协议 Topology 测试
│   └── xray/                 # 官方 xray (Xray-core) 二进制适配器（支持 VLESS/VMess/Trojan/SS/SS2022，免补丁 Per-UUID）
│       ├── adapter.go        # 实现 core.Driver 与 core.Engine，init() 自动注册 "xray"（别名 "xray-core"/"vless"）
│       ├── config.go         # ConfigIR -> Xray JSON、lsi/inbounduser/lsrules/lso 解析、adu/ado/adrules 生成
│       ├── metrics.go        # 解析 xray api statsquery JSON -> 单调增量追踪（支持多入站 <tag>|<uuid> 隔离）
│       ├── runner.go         # 可注入的 CLI 执行层（默认 15s 超时 os/exec）
│       └── xray_test.go      # Attach 自动发现、热同步、统计增量/重启归零、共享出口、免补丁 Per-UUID 与多节点测试
├── egress/
│   ├── socks5.go             # 纯标准库本地 SOCKS5 出口中枢（Linux splice 零拷贝、零分配 UDP、动态 UUID/多入站鉴权/计费/限速/秒踢）
│   ├── upstream.go           # 纯标准库直连与链式 SOCKS5 上游拨号/UDP 中继（TCP CONNECT + UDP ASSOCIATE 帧直通）
│   └── socks5_test.go        # 本地直连、动态 UUID 鉴权计费秒踢、多入站归属、双跳链式 SOCKS5 TCP+UDP 端到端测试
├── patches/
│   ├── mita-egress-user-passthrough.patch  # 可选 6 行补丁：让 mita 支持 egress user="$USER" 透传真实会话 UUID
│   ├── xray-socks-user-passthrough.patch   # 可选 9 行补丁：让大规模 xray 节点用单条规则 O(1) 透传 "$USER"
│   └── README.md             # 补丁原理与编译说明
├── core/
│   ├── engine.go             # 【核心契约】Driver (含 DefaultInboundTag)、Engine (含 PollStats)、AttachOptions、EgressEndpoint、TrafficHook
│   ├── registry.go           # 运行时适配器注册表（RegisterDriver / GetDriver / DriverNames）
│   ├── ir.go                 # 与内核无关的配置中间表示（ConfigIR / InboundIR / MieruIR / OutboundIR / RouteRuleIR）
│   ├── xboard.go             # Xboard 面板配置拉取、Topology IR 组装与 ECDSA P-256 自签证书生成
│   ├── user_delta.go         # 认证增量对比 UserChanges（跳过仅限速变更，防止无意义重载）
│   ├── user_manager.go       # 严格凭据认证 AuthenticateCredential() / 身份解析 ResolveUser() 与双层双向令牌桶管理
│   ├── checkpoint.go         # 原子持久化未上报流量检查点（-state-file，抗面板断联 + 进程崩溃重启）
│   └── atomicfile.go         # 跨平台原子文件替换（保留原文件权限与 Unix UID/GID 归属，不锁死非 root 代理服务）
├── counter/
│   ├── counter.go            # 纯标准库 atomic.Int64 原子流量账本（含 ReadFrom splice 透传、Delta 游标与事务确认）
│   └── ratelimit.go          # 纯标准库纳秒令牌桶（Wait/Allow/Active + 零协程 Track 连接追踪与 Close 秒踢）
├── panelapi/
│   ├── minhttp.go            # 纯标准库 HTTP/1.1 客户端（sync.Pool 复用 4KB 缓冲，8MB 响应上限，零 net/http）
│   ├── client.go             # Xboard UniProxy API 客户端（含 Mieru/VLESS/HY2 节点配置解析）
│   ├── node_config.go        # Xboard NodeConfig 解析（含 VLESS ML-KEM-768、REALITY mldsa65Seed、Mieru protocol_settings）
│   ├── topology.go           # 多节点 topology.json 解析与校验
│   ├── sync.go               # 周期同步循环：拉用户 -> 热更新 -> BeforeSnapshot(PollStats) -> SnapshotDelta -> Push -> Commit
│   ├── multi.go              # 双节点合并同步适配
│   └── local.go              # 本地静态用户文件适配
└── scripts/build.sh          # 纯标准库零依赖构建脚本（支持本机与 Linux amd64/arm64 交叉编译）
```

---

## 快速上手：给宿主机已运行的官方 `mita` (Mieru) 套壳

### 编译（纯标准库，零外部依赖）

```bash
# 当前平台构建
./scripts/build.sh local
# 或交叉编译 Linux amd64 / arm64
./scripts/build.sh linux

# 查看已内置的外部内核适配器
./mini-agent-shell adapters
./mini-agent-shell capabilities -core mita
```

### 场景 1：纯 Attach 模式（直接接管已运行的原版官方 `mita`）

宿主机已通过 `systemd` 运行着官方 `mita` 并配好了端口、`mtu`、`trafficPattern` 等参数。直接启动 `mini-agent-shell`，**不传 `-config`**，外壳会自动执行 `mita describe config` 读取并完整保留现有配置，只动态接管 `users` 同步与流量统计：

```bash
./mini-agent-shell \
  -core mita \
  -core-bin /usr/bin/mita \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 31 \
  -panel-every 1m
```

- **启动防重复计费**：Attach 时自动读取一次 `mita get metrics` 作为基线（`Seed`），只上报 Attach 之后产生的新增流量。
- **零停机热更新**：Xboard 用户列表变更时，写入临时 `0600` 配置文件执行 `mita replace config` + `mita reload`，随后立即删除临时文件；现有客户端连接不断开。
- **Xboard 凭据自动兼容**：自动以 `username = UUID, password = UUID` 写入 `mita`（精确匹配 Xboard `ClashMeta.php` `buildMieru` 下发格式）；若本地静态 `users.json` 指定了非数字 `name` 则优先使用该 `name`。
- **退出不杀宿主机服务**：在 Attach 模式下停止 `mini-agent-shell` 时，会先 `FinalFlush` 上报最后一批流量，但**不会关闭**宿主机 `systemd` 管理的 `mita` 守护进程。

### 场景 2：开启外置节点限速与/或链式多跳出站（原版官方 `mita` 免补丁可用）

加上 `-node-rate-mbps` 或 `-upstream` 后，外壳会自动在本地 `127.0.0.1` 启动纯标准库 SOCKS5（TCP + UDP）出口中枢，并自动将一条全局 `egress` 规则注入 `mita`：

```bash
# 节点级双向限速 500 Mbps + 链式转发到上游 SOCKS5（如本地 SS/VLESS/WireGuard 出口隧道或落地机）
./mini-agent-shell \
  -core mita \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 31 \
  -node-rate-mbps 500 \
  -upstream socks5://user:pass@127.0.0.1:10808
```

> 注：由于官方 `mita reload` 仅热更新用户和监听端口、不热更新 `egress` 字段，首次检测到 `egress` 变化时会执行一次 `mita stop` + `mita start` 使其生效，此后的所有用户同步全部走零停机 `mita reload`。

### 场景 3：开启 Per-UUID 全能模式（单用户限速 + 删人秒踢 + 壳子计费 + 链式出站）

对 `mita` 应用 6 行补丁 [`patches/mita-egress-user-passthrough.patch`](patches/mita-egress-user-passthrough.patch) 后，启动时加上 `-egress-user-passthrough`：

```bash
./mini-agent-shell \
  -core mita \
  -egress-user-passthrough \
  -node-rate-mbps 500 \
  -upstream direct \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 31
```

此时外壳会自动向 `mita` 注入 `socks5Authentication.user = "$USER"`，跳过冗余的 `mita get metrics` 轮询，在本地出口中枢直接完成：
- 按 Xboard 单用户 `speed_limit`（Mbps）实时双向限速，动态修改限速不断流（无活跃限速自动回切 Linux `splice(2)` 零拷贝）；
- 面板删除/封禁用户后，立即踢断该用户全部活跃 TCP 与 UDP 会话；
- 实时拒绝未授权 UUID，并按面板数字 ID 精准统计上/下行流量。

### 场景 4：从 Xboard 生成官方 `mita` 初始配置

```bash
./mini-agent-shell xboard-generate-config \
  --core mita \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 31 \
  --out mita.json

./mini-agent-shell \
  -core mita \
  -config mita.json \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 31
```

---

## 快速上手：给宿主机已运行的官方 `xray` 套壳（免补丁全能）

### 场景 1：纯 Attach 模式（直接接管已运行的官方 `xray`，支持 VLESS / VMess / Trojan / SS / SS2022）

只需确保宿主机 `xray` 配置已开启本地 `api`（包含 `HandlerService`、`StatsService`、`RoutingService`）以及 `stats` + `policy.levels.0` 用户统计开关。直接启动 `mini-agent-shell -core xray`，外壳会自动通过 `xray api lsi` 发现现网入站协议/Tag（包括自定义入站 Tag）、自动接管用户热增删与按 UUID 流量统计：

```bash
./mini-agent-shell \
  -core xray \
  -core-bin /usr/local/bin/xray \
  -core-api 127.0.0.1:10085 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 12
```

### 场景 2：原版官方 `xray` 免补丁开启 Per-UUID 限速 + 删人秒踢 + 链式出站

无需修改或重编 `xray`！直接加上 `-egress-user-passthrough`（以及可选的 `-node-rate-mbps` / `-upstream`）：

```bash
./mini-agent-shell \
  -core xray \
  -core-api 127.0.0.1:10085 \
  -egress-user-passthrough \
  -node-rate-mbps 500 \
  -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 12
```

- **全程零重启、热插拔**：启动时自动清理残留的 `mini-agent-shell-*` 规则与出站并批量热注入新规则；退出 `mini-agent-shell` 时自动执行 `rmrules` + `rmo` 卸载动态规则，宿主机 `systemd` 管理的 `xray` 立即回退到原默认出口而不黑洞。
- **路由顺序提示**：`xray api adrules -append` 会将动态规则追加到现有 `routing.rules` 末尾（天然保留你原有的 `geoip:private -> block` 等安全拦截规则），因此使用出口中枢时请勿在原 `xray` 配置中放置无条件全匹配 `inboundTag -> direct` 的拦截规则（直接把 `direct` 放在 `outbounds[0]` 作为默认出口即可）。

### 场景 3：从 Xboard 一键生成官方 `xray` 配置（含 REALITY + ML-KEM-768 + `mldsa65Seed`）

```bash
./mini-agent-shell xboard-generate-config \
  --core xray \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 12 \
  --out xray.json

# 可由 systemd 运行 xray run -c xray.json，或直接通过 -exec-start 拉起：
./mini-agent-shell \
  -core xray \
  -config xray.json \
  -exec-start "/usr/local/bin/xray run -c xray.json" \
  -egress-user-passthrough \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 12
```

---

## 快速上手：给宿主机已运行的官方 `sing-box` 套壳（免补丁全能 + 双协议 VLESS & HY2）

### 场景 1：接管宿主机官方 `sing-box`（推荐：免补丁开启 `-egress-user-passthrough`）

直接指向宿主机现有的 `/etc/sing-box/config.json`（不传 `-config` 默认读取 `/etc/sing-box/config.json`）。外壳会完整保留你现有的 `tls`/`reality`/`masquerade`/`sniff`/`dns` 等配置，每次变更均先通过 `sing-box check -c <tmp>` 校验再原子替换并 `systemctl reload sing-box`（或 `SIGHUP`，支持环境变量 `SINGBOX_RELOAD_CMD` 自定义重载命令）：

```bash
./mini-agent-shell \
  -core singbox \
  -core-bin /usr/bin/sing-box \
  -config /etc/sing-box/config.json \
  -egress-user-passthrough \
  -node-rate-mbps 500 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 21
```

- **默认零丢账精准计费**：由于官方 Release 版 `sing-box` 默认不含 `with_v2ray_api`、且 Clash API `/connections` 元数据不包含用户身份并会漏掉短连接，`mini-agent-shell -core singbox` 启动时会自动启用本地 SOCKS5 Per-UUID 出口透传，通过 `auth_user` 将每个用户的流量送入壳子本地中枢，**100% 精准统计 TCP + UDP 流量且 `SIGHUP` 重载零丢账**，同时获得单用户实时限速、删人秒踢与 `-upstream` 链式出站。
- **严格保留原有安全拒绝规则优先级并防绕过计费**：出口规则会自动插入在所有既有 `sniff`、`resolve`、`hijack-dns` 与带条件的 `reject`/`block` 安全规则（如 `ip_is_private: true`、`ip_cidr` 内网拦截）**之后**；若原有配置在 `reject` 规则**之前**存在会匹配当前接管入站的普通转发规则（如 `domain_suffix -> warp`），启动时将直接报错拒绝自动接管，杜绝部分流量绕过本地 SOCKS5 计费中枢。
- **事务性更新、权限保持与单实例精准重载**：每次变更先执行 `sing-box check -c <tmp>`，通过后保留原文件权限与 Unix `UID/GID` 原子替换并只重载当前接管的单个 `sing-box` 实例（依次支持 `SINGBOX_RELOAD_CMD`、`SINGBOX_PID_FILE`、显式 `SINGBOX_SERVICE`、校验 `MainPID` `/proc/<pid>/cmdline` 匹配当前 `-config` 后才执行的默认 `systemctl reload sing-box`、以及 Linux `/proc` 唯一配置路径匹配，绝不盲目 `pkill -x` 或误重载其他实例）；若重载失败会自动原子回滚旧配置文件及权限。
- **退出自动卸载**：Attach 模式下退出 `mini-agent-shell` 时，会自动剔除 `mini-agent-shell-*` 动态规则与出站并重新校验重载，宿主机 `sing-box` 不会出现黑洞。

### 场景 2：单实例同时跑 VLESS-REALITY + Hysteria2（或 Topology 多节点）

```bash
# 从 Xboard 同时拉取 VLESS 与 Hysteria2 节点配置生成 sing-box 1.11+ JSON
./mini-agent-shell xboard-generate-config \
  --core singbox \
  --node-mode both \
  --vless-node-id 21 \
  --hy2-node-id 22 \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --out singbox.json

# 启动并接管双节点（支持 -hy2-up-mbps / -hy2-down-mbps / -hy2-ignore-client-bandwidth）
./mini-agent-shell \
  -core singbox \
  -config singbox.json \
  -exec-start "/usr/bin/sing-box run -c singbox.json" \
  -egress-user-passthrough \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 21 \
  -panel-hy2-node-id 22
```

### 场景 3：部署或接管 AnyTLS 节点（通过官方 `sing-box` 1.12+）

```bash
# 从 Xboard 拉取 AnyTLS 节点配置（自动解析 padding_scheme、自签 TLS 证书或 REALITY）
./mini-agent-shell xboard-generate-config \
  --core singbox \
  --node-mode anytls \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 41 \
  --out anytls.json

# 启动并自动开启免补丁 Per-UUID 精准计费、单用户限速、删人秒踢与链式出站
./mini-agent-shell \
  -core singbox \
  -config anytls.json \
  -exec-start "/usr/bin/sing-box run -c anytls.json" \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 41 \
  -panel-node-type anytls
```

---

## 快速上手：给宿主机独立官方 `hysteria` (Hysteria 2) 套壳（零重启 + 原生踢人）

### 场景 1：纯 Attach 模式（接管已运行的官方 `hysteria-server`）

宿主机 `/etc/hysteria/config.yaml`（或 `.json`）必须开启 `auth.type: http` 与 `trafficStats`（启动时会强校验这两项及 `GET /traffic` 连通与鉴权，未接管成功直接报错拒绝启动）：

```yaml
auth:
  type: http
  http:
    url: http://127.0.0.1:18080/auth
trafficStats:
  listen: 127.0.0.1:9999
  secret: your_secret
```

直接启动 `mini-agent-shell -core hysteria`，外壳会自动解析 YAML/JSON 配置中的 `auth.http.url` 与 `trafficStats`（可用 `-core-api`、`HYSTERIA_API_SECRET`、`HYSTERIA_AUTH_LISTEN` 覆盖）：

```bash
./mini-agent-shell \
  -core hysteria \
  -config /etc/hysteria/config.yaml \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 22
```

- **严格凭据鉴权 + Attach 强校验 + 零重启**：HTTP 回调仅接受真实用户 UUID/密码（严格拒绝可枚举数字 ID、显示用户名及跨用户伪造标签）；Attach 模式校验 `-config`、`auth.type=http` 与固定非 `:0` 回调端口，启用本地出口时同步核对 SOCKS5 凭据与 `acl.inline`（含流式数组）/`acl.file` 路由（分容器或自定义场景可设 `HYSTERIA_TRUST_EXTERNAL_AUTH=1` 跳过静态配置文件校验）；新用户秒连生效，0 改配置、0 重启。
- **代次版本化重试踢人与崩溃对账**：删用户时先在鉴权回调内存即时吊销，再加入代次版本化 `pendingKick` 队列调用 `POST /kick`（避免并发重加/再删竞态抹除新踢人任务）；进程冷启动或崩溃重启后的首次同步会自动查询 `GET /online`，发现已不在面板活跃列表中的存量在线会话立即补踢。
- **精准计费与抗重启**：通过 `GET /traffic` 采集（自动映射服务端 `rx` 为用户上行、`tx` 为用户下行），启动 `Seed` 去重历史流量并兼容 `hysteria` 重启归零，叠加 `-state-file` 检查点避免壳子重启丢失未上报增量。
- **安全合并既有 ACL 与失败回滚**：托管 JSON 模式下注入 `socks5` 出口时，保留原文件权限/Unix 归属、既有出站及所有 `reject(...)` 安全规则在 `mini-agent-shell-egress(all)` 之前（若引用外部 `acl.file` 则拒绝自动覆盖）；若随后拉起子进程或 `trafficStats` 健康检查失败，会自动原子回滚原配置文件；独立官方 `hysteria` 不支持单用户 Per-UUID 限速（单用户 HY2 限速请使用 `-core singbox`）。

### 场景 2：从 Xboard 一键生成官方 `hysteria` 配置并接入壳子出口限速/链式

```bash
./mini-agent-shell xboard-generate-config \
  --core hysteria \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --panel-node-id 22 \
  --out hysteria.json

./mini-agent-shell \
  -core hysteria \
  -config hysteria.json \
  -exec-start "/usr/local/bin/hysteria server -c hysteria.json" \
  -node-rate-mbps 500 \
  -upstream socks5://user:pass@127.0.0.1:10808 \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 22
```

### 查询本地实时流量与健康状态（只读接口）

```bash
# 查询累积流量（返回 { "<inboundTag>": { "<panel_uid>": [<up_bytes>, <down_bytes>] } }）
curl --unix-socket /tmp/mini-agent-shell.sock http://localhost/stats
# 查询未上报的增量流量（只读，不修改计数；任何 ?reset=1 请求均返回 403 Forbidden）
curl --unix-socket /tmp/mini-agent-shell.sock "http://localhost/stats?delta=1"
# 健康检查
curl --unix-socket /tmp/mini-agent-shell.sock http://localhost/health
```

---

## 扩展指南：如何为其他官方二进制新增适配器（供后续 Agent 参考）

本仓库采用**运行时注册 + 零重型依赖**设计，新增一个外部官方二进制适配器（例如 `adapter/hysteria`、`adapter/xray`、`adapter/singbox`）只需 3 步：

1. **新建包 `adapter/<name>/`**，实现 [`core.Driver`](core/engine.go) 与 [`core.Engine`](core/engine.go)：
   ```go
   type Driver interface {
       Name() string
       DefaultNodeType() string
       DefaultInboundTag() string
       Capabilities() BuildCapabilities
       MarshalConfig(ir ConfigIR) ([]byte, error)
       NewEngine(opts AttachOptions, hook *TrafficHook) (Engine, error)
   }

   type Engine interface {
       Start() error
       Close() error
       InboundTags() []string
       ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error
       PollStats(ctx context.Context) error
   }
   ```
   - **参考对接方式**：
     - **官方 `hysteria` (Hysteria2)**：启动本地 HTTP 鉴权回调（对应 `auth.type: http`），`PollStats` 轮询 `GET /traffic` 按单调增量写入 `hook.Storage`，首次同步调用 `GET /online` 核对存量会话，删用户时通过代次版本化队列调用 `POST /kick`。
     - **官方 `xray`**：通过本地 CLI (`xray api adu`/`rmu`/`statsquery`) 实现热增删用户与 `PollStats`，或在路由规则中按用户指向壳子本地 SOCKS5（免补丁支持 Per-UUID 透传）。
     - **官方 `sing-box`**：生成配置 + `sing-box check` 事务性热重载，通过路由规则按 `auth_user` 指向壳子本地 SOCKS5 实现零丢账按用户计费与限速。
2. 在 `adapter/<name>/` 的 `init()` 中调用 `core.RegisterDriver(NewDriver(), aliases...)`。
3. 在 [`cmd/mini-agent-shell/main.go`](cmd/mini-agent-shell/main.go) 中添加一行 `_ "mini-agent-shell/adapter/<name>"` 即可通过 `-core <name>` 在运行时切换。

---

## 内存与依赖红线（修改代码前必读）

1. **保持零第三方依赖与零 `net/http`**：[`go.mod`](go.mod) 不引入任何代理内核源码（如 `xray-core`、`mieru`、`sing-box`）及重型框架；面板通信统一走 [`panelapi/minhttp.go`](panelapi/minhttp.go)（4KB `sync.Pool` 复用缓冲），本地 `/stats` 走手写极简 HTTP/1.1 解析器。
2. **数据面转发必须零拷贝或池化缓冲**：[`egress/socks5.go`](egress/socks5.go) 在 Linux 无限速路径走 `splice(2)` 零拷贝，限速路径走 16KB `sync.Pool` TCP 缓冲；UDP 走池化原地编码与 2 分钟空闲回收，禁止在数据包热路径 `make([]byte, ...)`。
3. **保留增量对比与零无谓子进程调用**：在 `ApplyUsersByInbound` 中必须先用 [`core.UserChanges`](core/user_delta.go) 判断凭据是否真的变更，避免每分钟无变化时重复 spawn 外部二进制。
4. **保留启动基线去重与重启归零保护**：采集累计型外部统计（如 `mita get metrics`）时必须在 `Start()` 时 `Seed` 基线，并在 `cur < prev` 时按 `delta = cur` 处理外部内核重启；启用 `UserPassthrough` 时直接跳过外部指标轮询以防双倍计费。
5. **保留运行时内存护栏**：[`cmd/mini-agent-shell/main.go`](cmd/mini-agent-shell/main.go) 默认启用 `-procs 1`（`GOMAXPROCS(1)`，高核高并发可设 `-procs 2` 或 `-procs 0`）、`-mem-limit-mb 32`、`-gc-percent 50` 及启动后主动 `debug.FreeOSMemory()`。

---

## 命令行参数一览

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-core` | `mita` | 外部官方二进制适配器名称（支持 `mita`/`mieru`、`xray`/`xray-core`/`vless`、`singbox`/`sing-box`/`sb`、`hysteria`/`hysteria2`/`hy2`） |
| `-core-bin` | `""` | 宿主机官方二进制路径（留空使用适配器默认名如 `mita`、`xray`、`sing-box`、`hysteria`） |
| `-core-api` | `""` | 外部内核控制面 API 地址（`xray` 默认 `127.0.0.1:10085`，`hysteria` `trafficStats` 默认 `127.0.0.1:9999`） |
| `-exec-start` | `""` | 可选启动命令（Attach 模式下留空，由 systemd 管理官方内核；填写则在内核未运行时自动拉起） |
| `-config` | `""` | 可选基础配置文件路径（`mita`/`xray` 留空读取现网运行态配置；`singbox` 留空默认 `/etc/sing-box/config.json`；`hysteria` Attach 模式强制校验） |
| `-inbound-tag` | `""` | 可选流量归属入站 Tag 过滤/覆盖（单入站 Attach 模式下自动绑定发现的真实入站 Tag） |
| `-egress-listen` | `""` | 本地 SOCKS5 出口控制中枢监听地址（设置 `-node-rate-mbps` / `-upstream` / `-egress-user-passthrough` 时自动启用 `127.0.0.1:0`） |
| `-upstream` | `""` | 出口上游：`""` / `direct` 直连，或 `socks5://[user:pass@]host:port`（`socks5h://`）链式多跳转发（支持 TCP + UDP） |
| `-egress-user-passthrough` | `false` | 开启出口中枢 Per-UUID 模式：动态 UUID 鉴权、按 UUID 计费、单用户实时双向限速与删人秒踢（`xray` / `singbox` 免补丁原生支持；`mita` 自动注入 `$USER`） |
| `-api` | `unix:/tmp/mini-agent-shell.sock` | 只读本地 `/stats` 与 `/health` 监听地址（支持 `unix:/path` 或 `127.0.0.1:port`，留空禁用；禁止 `?reset=1`） |
| `-state-file` | `""`（默认关闭） | 可选：未上报增量流量原子持久化检查点路径（默认保持无状态以防 Xboard 非幂等重发；如需跨崩溃补报可指定如 `/var/lib/mini-agent-shell/state.json`） |
| `-users` | `""` | 本地静态用户 JSON 文件路径（无面板模式调试用） |
| `-panel-url` / `-panel-token` | `""` | Xboard / UniProxy 面板地址与节点 Token |
| `-panel-node-id` / `-panel-node-type` | `""` / 跟随适配器 | 面板节点 ID 与节点类型（`mita` 默认 `mieru`） |
| `-panel-every` | `1m` | 面板用户同步与增量流量上报间隔 |
| `-topology` | `""` | 多节点拓扑 JSON 路径 |
| `-topology-attach` | `false` | 多节点 Attach 模式：仅用 `-topology` 映射多节点与现网入站 Tag，不覆盖宿主机已有配置文件（适合套 CF 的 WS/gRPC/XHTTP 多节点接管） |
| `-node-rate-mbps` | `0` | 节点级双向共享限速（Mbps，通过本地 SOCKS5 出口中枢生效；`0` 禁用） |
| `-procs` | `1` | Go 并发线程上限 `GOMAXPROCS`（`0` 使用全部 CPU 核，可被环境变量 `GOMAXPROCS` 覆盖） |
| `-mem-limit-mb` | `32` | Go 运行时软内存上限（`GOMEMLIMIT`，MiB） |
| `-gc-percent` | `50` | Go GC 触发比例（`GOGC`） |
| `-scavenge-every` | `0` | 定时归还空闲物理页给操作系统的周期（如 `30s`，`0` 禁用） |
| `-debug-runtime-log` / `-debug-runtime-every` | `""` / `1s` | 可选运行时与 cgroup 内存 CSV 诊断采样 |

---

## 测试验证

```bash
go test -count=1 -v ./...
./scripts/build.sh local
```
