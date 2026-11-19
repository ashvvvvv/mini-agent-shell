# mini-agent-shell (`mini-xray-agent`)

提取自 `mini-sb-agent` 的**超轻量、与内核解耦的外置节点控制与流量统计壳（Agent Shell）**。

本仓库将**外置控制壳**（原子流量统计、双层双向令牌桶限速、Xboard/UniProxy 面板同步、单进程多节点 `topology.json` 隔离、本地 `/stats` Socket 服务、内存回收与运行时诊断）与**底层转发内核**彻底解耦：
- 外置壳仅依赖接口契约 [`core.Driver`](core/engine.go) 与 [`core.Engine`](core/engine.go)，**零内核依赖、零 `net/http` 依赖**。
- 当前内置了两套深度内存优化的可插拔内核驱动：
  - **`xray-core` 驱动**（[`core/xray/`](core/xray/)，默认启用）：支持 VLESS + REALITY + ML-KEM-768、Hysteria2、Direct/Shadowsocks 出站；
  - **`mieru` 驱动**（[`core/mieru/`](core/mieru/)，`-tags with_mieru` 启用）：直接嵌入 `github.com/enfein/mieru/v3` 的 `protocol.Mux`，**零 `xray-core`、零 `gRPC`、零 `net/http` 依赖**（裁剪二进制约 9.8 MB），支持 TCP/UDP 双传输、端口范围、TrafficPattern 与 Direct/Shadowsocks/SS2022 出站。
- 后续也可在不改动外壳一行代码的前提下无缝接入 `sing-box`、`mihomo` 或自研转发内核。

---

## 目录与模块职责（Agent 导航地图）

```text
.
├── cmd/mini-xray-agent/
│   ├── main.go                    # 与内核无关的 CLI 入口、生命周期管理、/stats 服务与 GC/内存控制
│   ├── driver_xray.go             # 默认注入 xray.Driver（!core_custom && !with_mieru）
│   ├── driver_mieru.go            # 注入 mieru.Driver（-tags with_mieru，完全剔除 xray-core 依赖）
│   ├── topology_panel.go          # 多节点 topology 模式的并发面板拉取、动态入站同步与按节点流量上报
│   └── runtime_debug.go           # 可选 CSV 运行时诊断采样（Go Heap/Sys/Goroutines + Linux VmRSS/cgroup）
├── core/
│   ├── engine.go                  # 【核心抽象边界】Engine、Driver、TrafficHook、BuildCapabilities 定义
│   ├── ir.go                      # 内核无关的配置中间表示（ConfigIR / InboundIR / MieruIR / OutboundIR / RouteRuleIR）
│   ├── xboard.go                  # Xboard 面板配置拉取、Topology 组装与 ECDSA P-256 自签证书生成
│   ├── user_delta.go              # 用户热更新增量计算 UserChanges（区分认证变更 vs 仅限速变更）
│   └── user_manager.go            # UUID/密码/用户名统一映射为面板数字 ID 字符串、单用户+节点级双向令牌桶管理
├── core/mieru/                    # 【Mieru 原生内核驱动实现（-tags with_mieru）】
│   ├── driver.go                  # mieru.Driver 实现与 BuildCapabilities 上报
│   ├── config.go                  # ConfigIR <-> JSON 序列化，同时兼容官方独立 mita server_config.json
│   ├── engine.go                  # 基于 protocol.Mux 的多入站引擎、原子热更新 SetServerUsers、16KB 池化 TCP/UDP 转发
│   ├── outbound_ss_*.go           # 条件编译：Shadowsocks / SS2022 出站（sing-shadowsocks，minimal 默认剔除）
│   └── userlimit_*.go             # 条件编译：用户级限速开关
├── core/xray/                     # 【Xray-core 内核驱动实现】
│   ├── distro_base.go             # xray.Driver 实现与极简 Xray feature 注册（不含庞大内置模块）
│   ├── engine.go                  # xray.Engine 生命周期、HandlerManager 增量 AddUser/RemoveUser 热更新
│   ├── dispatcher.go              # HookedDispatcher：包装上游 DefaultDispatcher，注入统计、限速、16KB Pipe 限额与 CanSpliceCopy=3
│   ├── config.go                  # 直接构造 Xray Protobuf 配置（兼容 Xray 原生 JSON 与 mini-sb-agent/sing-box 风格 JSON）
│   ├── xboard_config.go           # 将通用 core.ConfigIR 序列化为 Xray JSON 格式（MarshalConfigIR）
│   ├── protocol_vless_*.go        # 条件编译：VLESS 入站 + REALITY (mldsa65Seed) + ML-KEM-768 (mlkem768x25519plus)
│   ├── protocol_hy2_*.go          # 条件编译：Hysteria2 入站 + salamander 混淆 + brutal 拥塞控制 + QUIC 窗口限额
│   ├── protocol_ss_out_*.go       # 条件编译：Shadowsocks / SS2022 出站
│   └── userlimit_*.go             # 条件编译：用户级限速开关
├── counter/
│   ├── counter.go                 # 基于 sync/atomic.Int64 的每入站、每用户上下行流量计数器（支持 Delta 游标与事务确认）
│   └── ratelimit.go               # 基于 CAS 纳秒令牌桶的 net.Conn 与流式限速原语
├── panelapi/
│   ├── minhttp.go                 # 纯标准库极简 HTTP/1.1 客户端（sync.Pool 复用 4KB 缓冲，8MB 响应上限，拒绝引入 net/http）
│   ├── client.go                  # Xboard UniProxy API 客户端（支持 ETag / If-None-Match 304 零分配缓存）
│   ├── node_config.go             # Xboard 节点配置解析（含 VLESS Encryption mlkem768x25519plus 与 REALITY mldsa65Seed 解析）
│   ├── topology.go                # 多节点 topology.json 解析、端口冲突校验与 Tag 生成
│   ├── sync.go                    # 周期同步循环：拉取用户 -> 热更新 -> SnapshotDelta -> 上报成功后再 CommitSnapshot
│   ├── multi.go                   # 双节点（VLESS + HY2）合并同步适配
│   └── local.go                   # 本地静态用户文件适配
├── scripts/build.sh               # 主构建 + 6 变体条件编译裁剪矩阵 + capabilities 自检脚本
└── topology.example.json          # 多节点独立入站/出站拓扑配置示例
```

---

## 架构设计与跨内核扩展指南（供后续 Agent 开发参考）

### 1. 核心接口契约 (`core/engine.go`)

外壳（`cmd/mini-xray-agent`）只认识以下两个接口和一个钩子对象：

1. **`core.Driver`（内核工厂与配置编排翻译器）**：
   ```go
   type Driver interface {
       Name() string
       Capabilities() BuildCapabilities
       MarshalConfig(ir ConfigIR) ([]byte, error)
       NewEngineFromFile(path string, tuning HY2Tuning, hook *TrafficHook) (Engine, error)
   }
   ```
   > Xboard 节点配置拉取、单/双节点与多节点 Topology 路由编排、以及 ECDSA P-256 自签 TLS 证书生成已统一收口至 [`core/xboard.go`](core/xboard.go) 并产出内核无关的 [`core.ConfigIR`](core/ir.go)；新内核只需实现 `MarshalConfig(ir ConfigIR)` 将中间表示翻译为目标内核配置即可，无需重复对接面板 API。
2. **`core.Engine`（运行态内核实例）**：
   ```go
   type Engine interface {
       Start() error
       Close() error
       InboundTags() []string
       ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error
   }
   ```
3. **`core.TrafficHook`（双模式流量与限速桥接器）**：
   为兼容不同架构的代理内核，`TrafficHook` 同时提供两种拦截入口：
   - **模式 A：面向 `net.Conn` 的内核（如已实现的 [`core/mieru/`](core/mieru/engine.go)，以及 `sing-box`、`mihomo`）**
     在内核路由连接时直接调用 `conn = hook.WrapConn(conn, inboundTag, rawUser)`。它会自动完成：
     `rawUser -> "<id>"`（面板用户 ID 字符串）映射、`counter.NewConnCounter` 原子字节统计、节点级双向限速与用户级双向限速包装。
   - **模式 B：面向 `Buffer / Pipe / Link` 流的内核（如 `xray-core`）**
     在内核 Dispatcher 中调用 `hook.Storage(inboundTag, rawUser)` 获取 `*counter.TrafficStorage`，并调用 `hook.DirectionalLimiters(rawUser)` 获取 `(nodeRead, nodeWrite, userRead, userWrite *counter.RateLimiter)`，在 `buf.Reader` / `buf.Writer` 层按块计数与限速（详见 [`core/xray/dispatcher.go`](core/xray/dispatcher.go)）。

### 2. 如何新增或替换另一个内核（例如接入 `sing-box`）

1. 新建包 `core/singbox/`，实现 `core.Driver`（包括将 `core.ConfigIR` 转为目标配置格式的 `MarshalConfig`）与 `core.Engine`（可参考 [`core/mieru/`](core/mieru/)）。
2. 在用户热更新方法 `ApplyUsersByInbound` 中，直接调用外壳提供的 [`core.UserChanges(oldUsers, newUsers)`](core/user_delta.go) 获取 `(removed, added)`：
   - 仅当认证凭据（UUID / Password / Name）发生增删改时，`removed` / `added` 才非空；无认证变更时直接跳过该入站，避免无意义的锁竞争或连接中断。
   - 对仅修改 `SpeedLimit` 的用户，`UserChanges` **不会**将其放入 `removed` / `added`（因为限速器由外置 `core.UserManager` 实时原子更新），从而保证修改限速不断流。
3. 在 `cmd/mini-xray-agent/` 下通过构建标签切换 `activeDriver`（当前 [`driver_xray.go`](cmd/mini-xray-agent/driver_xray.go) 使用 `//go:build !core_custom && !with_mieru`，[`driver_mieru.go`](cmd/mini-xray-agent/driver_mieru.go) 使用 `//go:build with_mieru && !core_custom`，新增驱动文件使用 `//go:build core_custom` 编译即可替换）。

---

## 内存优化机制与开发红线（重要！修改代码前必读）

本项目针对小内存 VPS（64MB~256MB RAM）做了深度内存裁剪。**后续任何 Agent 或开发者在修改代码时，严禁破坏以下 6 条红线**：

1. **严禁在 `core/xray/` 中引入 `github.com/xtls/xray-core/infra/conf`**
   - **原因**：`infra/conf` 是单体包，只要 import 它就会把 `wireguard`、`vmess`、`trojan`、`grpc`、`websocket`、`splithttp`、`kcp` 等所有协议强行链接进二进制并执行包级 `init()`，导致条件编译失效、RSS 暴涨 15~25 MB。
   - **做法**：所有 Xray 配置必须在 [`core/xray/config.go`](core/xray/config.go) 及 `protocol_*.go` 中直接组装 Protobuf 结构体（`*core.Config`）。
2. **严禁在 `panelapi/` 或 `cmd/` 中引入标准库 `net/http`**
   - **原因**：`net/http` 会拖入完整的 HTTP/2 客户端/服务端状态机与后台连接池开销。
   - **做法**：面板请求统一走 [`panelapi/minhttp.go`](panelapi/minhttp.go)（基于 `sync.Pool` 复用 4KB `bufio.Reader`，限制单次响应最大 8MB）；本地 `/stats` 走 [`cmd/mini-xray-agent/main.go`](cmd/mini-xray-agent/main.go) 中的极简 HTTP/1.1 解析器。
3. **严禁移除 `HookedDispatcher` 中的 `PerConnection: 16 * 1024` 缓冲区策略**
   - **位置**：[`core/xray/dispatcher.go`](core/xray/dispatcher.go)
   - **原因**：`xray-core` 默认在 `amd64`/`arm64` 上为每条 Pipe 设置 `512 KB` 缓存上限（双向即 `1 MB`/连接）。当客户端读取较慢产生背压时，大量并发连接会瞬间吃光内存。通过 `policy.ContextWithBufferPolicy(ctx, policy.Buffer{PerConnection: 16 * 1024})` 将单管道积压严格限制在 `16 KB`（2 个 8KB 块）。
4. **严禁移除 `HookedDispatcher` 中的 `CanSpliceCopy = 3`**
   - **位置**：[`core/xray/dispatcher.go`](core/xray/dispatcher.go)
   - **原因**：VLESS `xtls-rprx-vision` 在默认情况下会将 `CanSpliceCopy` 设为 `1` 或 `2`，触发底层 TCP `splice(2)` 零拷贝直通，从而**完全绕过 Dispatcher 的 `Link` 管道**，导致外置流量统计归零、限速失效。强制保持 `CanSpliceCopy = 3` 既能消除双重加密，又能保证所有字节经过外置计数与令牌桶。
5. **严禁将 Hysteria2 的 `QuicParams` 接收窗口留空为 `0`**
   - **位置**：[`core/xray/protocol_hy2_enabled.go`](core/xray/protocol_hy2_enabled.go)
   - **原因**：`xray-core` 的 `transport/internet/hysteria/hub.go` 在窗口为 `0` 时默认分配 `InitialStreamReceiveWindow = 8 MB`、`InitialConnectionReceiveWindow = 20 MB`。本项目将其默认值收敛为流窗口 `512 KB -> 2 MB`、连接窗口 `1 MB -> 4 MB` 动态缩放。
6. **保留运行时 GC 与启动后内存归还机制**
   - [`cmd/mini-xray-agent/main.go`](cmd/mini-xray-agent/main.go) 默认设置 `GOMAXPROCS(1)`、`-gc-percent 50`（`GOGC=50`）、`-mem-limit-mb 64`（`GOMEMLIMIT=64MiB`），并在引擎启动及首次用户加载完成后立即调用 `debug.FreeOSMemory()` 归还配置解析与证书生成的临时堆页。
7. **严禁在 `core/mieru/` 中引入 `github.com/enfein/mieru/v3/pkg/appctl`**
   - **原因**：`pkg/appctl` 会引入完整 `google.golang.org/grpc` 与 `net/http`；直接使用 `pkg/protocol.Mux` + `pkg/appctl/appctlcommon` + `apis/trafficpattern` 可保证 `-tags 'minimal with_mieru'` 产物 **0 `xray-core`、0 `gRPC`、0 `net/http`**。
   - 同时保留 [`core/mieru/engine.go`](core/mieru/engine.go) 中的 `NilFormatter` 静默日志、16KB `sync.Pool` TCP 转发缓冲、池化 UDP 缓冲、5 分钟 TCP Underlay 空闲回收、2 分钟 UDP Associate 空闲回收，以及 `UserChanges` 无变化跳过 `SetServerUsers`（避免每次面板轮询重建 `sourceUserCacheTable`）。

---

## 内置内核驱动支持的协议与特性

### A. Xray 驱动（默认构建）

1. **VLESS 入站 (`with_vless`)**
   - **REALITY**：支持 `dest`、`serverNames`、`privateKey`、`shortIds`、`xver`，以及新版后量子签名种子 **`mldsa65Seed`**。
   - **VLESS Encryption (`mlkem768x25519plus`)**：支持 Xray 原生后量子密钥交换服务端解密配置。既支持直接传入完整 `decryption` 字符串，也支持由 Xboard 面板下发 `encryption` + `encryption_settings`（`mode`、`ticket`、`server_padding`、`private_key`）并由 [`panelapi.ResolveVLESSDecryption`](panelapi/node_config.go) 自动合成。
   - **Vision 流控**：支持 `xtls-rprx-vision`，通过 `HookedDispatcher` 确保统计与限速准确。
2. **Hysteria2 入站 (`with_hysteria2`)**
   - 使用 `xray-core` 原生 Hysteria2 协议与传输层。
   - 支持 **`salamander`** UDP 混淆（自动映射为 Xray `finalmask.udp`）。
   - 支持 **`brutal` / `force-brutal`** 拥塞控制与上下行带宽宣告（`up_mbps` / `down_mbps` 或命令行 `-hy2-up-mbps` / `-hy2-down-mbps` / `-hy2-ignore-client-bandwidth`）。
3. **Direct & Shadowsocks 出站 (`with_shadowsocks_outbound`)**
   - 默认内置 `freedom`（`direct`）与 `blackhole`（`block`）出站。
   - 启用 `with_shadowsocks_outbound` 时支持传统 Shadowsocks AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`none`）及 **Shadowsocks 2022**（`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`）。
4. **双格式配置文件兼容 (`core/xray/config.go`)**
   - [`core/xray/config.go`](core/xray/config.go) 同时兼容两种 JSON 配置格式：
     1. **Xray 原生风格**：`inbounds[].protocol`、`settings.clients`、`streamSettings.security`、`streamSettings.realitySettings` / `hysteriaSettings`。
     2. **`mini-sb-agent` / `sing-box` 风格**：`inbounds[].type` (`vless` / `hysteria2`)、`users[].name`、`tls.reality`、`obfs` (`salamander`)、`up_mbps` / `down_mbps`。

### B. Mieru 驱动（`-tags with_mieru`）

1. **Mieru 原生服务端 (`enfein/mieru/v3`)**
   - 支持 **TCP / UDP / TCP+UDP** 传输、单端口与端口范围（`ports` / `port_range` / `portBindings`）、自定义 `mtu`、`trafficPattern`（支持 base64 字符串或原生 JSON 对象）、`tcpIdleTimeout` 与 `userHintIsMandatory`。
   - **完整兼容 Xboard Mieru 节点与客户端订阅**：自动解析 Xboard 顶层或 `protocol_settings` 下的 `transport`、`ports` / `port_range`、`mtu`、`traffic_pattern`；用户鉴权默认以 `username = UUID, password = UUID` 注册（精确匹配 Xboard `ClashMeta.php` 的 `buildMieru` 下发格式），若本地静态 `users.json` 指定了非数字 `name` 则优先使用该 `name`，所有流量均自动归集回面板数字 ID。
   - **原子热更新不断流**：通过 `protocol.Mux.SetServerUsers` 原子替换用户表，已建立连接不断开；仅修改限速时直接跳过用户表重建。
   - **TCP & UDP 全流量统计与双层限速**：`mux.Accept()` 出来的连接直接套用 `hook.WrapConn`，TCP CONNECT 与 UDP ASSOCIATE（`PacketOverStreamTunnel`）均自动受节点级+用户级双向令牌桶约束。
   - **双格式配置兼容 (`core/mieru/config.go`)**：同时兼容多入站拓扑 JSON 与官方独立 `mita` 的 `server_config.json` 格式。
   - **可选 Shadowsocks / SS2022 出站**：`-tags 'minimal with_mieru with_shadowsocks_outbound'` 可在零 `xray-core` 依赖下支持多节点 `topology.json` 中转落地。

---

## 编译与条件裁剪矩阵

使用 [`scripts/build.sh`](scripts/build.sh) 或直接使用 `go build`：

```bash
# 1. 一键构建 Xray 生产全功能版 + 全部裁剪变体（Xray 6 变体 + Mieru 2 变体）并运行 capabilities 自检
./scripts/build.sh all

# 2. 仅构建 Xray 全功能生产二进制（默认标签：!minimal，包含 VLESS + HY2 + SS 出站 + 用户限速）
./scripts/build.sh main
# 等价于：
go build -trimpath -ldflags="-s -w" -o mini-xray-agent ./cmd/mini-xray-agent

# 3. 仅构建 Mieru 独立内核变体（零 xray-core / 零 gRPC / 零 net/http）
./scripts/build.sh mieru
# 等价于：
go build -trimpath -ldflags="-s -w" -tags 'minimal with_mieru with_user_limit' -o build/mieru-direct ./cmd/mini-xray-agent
go build -trimpath -ldflags="-s -w" -tags 'minimal with_mieru with_shadowsocks_outbound with_user_limit' -o build/mieru-ss ./cmd/mini-xray-agent

# 4. 按需条件编译 Xray 6 个裁剪变体（未启用协议的代码与依赖会被彻底从二进制剔除）
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless' -o build/vless-direct ./cmd/mini-xray-agent
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_shadowsocks_outbound' -o build/vless-ss ./cmd/mini-xray-agent
go build -trimpath -ldflags="-s -w" -tags 'minimal with_hysteria2' -o build/hy2-direct ./cmd/mini-xray-agent
go build -trimpath -ldflags="-s -w" -tags 'minimal with_hysteria2 with_shadowsocks_outbound' -o build/hy2-ss ./cmd/mini-xray-agent
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_hysteria2' -o build/vless-hy2-direct ./cmd/mini-xray-agent
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_hysteria2 with_shadowsocks_outbound' -o build/vless-hy2-ss ./cmd/mini-xray-agent

# 5. 如需在 Xray minimal 下开启单用户限速，额外加上 with_user_limit 标签：
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_user_limit' -o build/vless-direct-limit ./cmd/mini-xray-agent
```

查看编译产物的内置能力清单：
```bash
./mini-xray-agent capabilities
```
输出示例：
```json
{
  "build_id": "vless-hy2-direct-ss",
  "core_type": "xray",
  "vless_inbound": true,
  "hysteria2_inbound": true,
  "shadowsocks_outbound": true,
  "direct_outbound": true,
  "user_rate_limit": true
}
```

---

## 命令行参数与运行模式

### 子命令：`xboard-generate-config`
从 Xboard / UniProxy 面板拉取节点配置并生成本地 `config.json`（若包含 Hysteria2 且本地无证书，会自动生成 ECDSA P-256 自签名证书）：

```bash
./mini-xray-agent xboard-generate-config \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --node-mode both \
  --vless-node-id 21 \
  --hy2-node-id 22 \
  --out config.json \
  --cert cert.pem \
  --key key.pem
```

### 主进程启动参数一览

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-config` | `config.json` | 核心配置文件路径（在 `-topology` 模式下作为生成的配置输出路径） |
| `-api` | `unix:/tmp/mini-xray-agent.sock` | 本地统计与健康检查监听地址（支持 `unix:/path` 或 `127.0.0.1:8080`，设为空字符串禁用） |
| `-users` | `""` | 本地静态用户 JSON 文件路径（无面板调试时使用） |
| `-panel-url` | `""` | Xboard / UniProxy 面板地址（留空则不启动面板同步） |
| `-panel-token` | `""` | 面板通訊密钥 Token |
| `-panel-node-id` | `""` | 主节点 ID（单节点模式，或双节点模式下的 VLESS 节点 ID） |
| `-panel-node-type` | `vless` | 主节点类型（`vless` 或 `hysteria` / `hysteria2`） |
| `-panel-hy2-node-id` | `""` | 双节点模式下的第二个节点（Hysteria2）ID |
| `-panel-hy2-node-type` | `hysteria` | 双节点模式下第二个节点的类型 |
| `-panel-every` | `1m` | 面板用户同步、配置轮询与增量流量上报间隔 |
| `-topology` | `""` | 多节点拓扑配置文件路径（参考 [`topology.example.json`](topology.example.json)，启用单进程多节点独立入站/出站隔离） |
| `-cert` / `-key` | `""` | `-topology` 模式下 Hysteria2 使用的 TLS 证书/私钥路径（默认在 `-config` 同目录生成 `cert.pem` / `key.pem`） |
| `-node-rate-mbps` | `0` | 节点级全局共享上下行限速（Mbps，`0` 表示不限制） |
| `-hy2-up-mbps` / `-hy2-down-mbps` | `0` | 覆盖 Hysteria2 服务端宣告的上下行带宽（Mbps） |
| `-hy2-ignore-client-bandwidth` | `false` | 强制忽略客户端宣告带宽，使用服务端 Brutal 带宽配置 |
| `-hy2-brutal-debug` | `false` | 开启 Hysteria2 Brutal 拥塞控制调试日志 |
| `-mem-limit-mb` | `64` | Go 运行时软内存上限（`GOMEMLIMIT`，单位 MiB，`0` 禁用；环境变量 `GOMEMLIMIT` 优先） |
| `-gc-percent` | `50` | Go GC 触发阈值百分比（`GOGC`，`0` 保持默认；环境变量 `GOGC` 优先） |
| `-scavenge-every` | `0` | 定时强制 GC 并向操作系统归还空闲物理页的周期（如 `30s`，`0` 禁用） |
| `-debug-runtime-log` | `""` | 可选 CSV 诊断日志输出路径（记录 Heap/RSS/cgroup 内存曲线） |
| `-debug-runtime-every` | `1s` | 运行时 CSV 诊断采样间隔 |

---

## 流量统计与数据流契约

1. **统一用户标识 (`"<id>"` 数字 ID 字符串)**：
   - 面板下发的用户 `id`（例如 `123`）在 `TrafficHook`、`/stats` 与面板 `PushTraffic` 上报中统一规范化为数字 ID 字符串 `"123"`；传入内核账号时默认将 `Name` 规范为 `"123"`、`Password` 在为空时回退为 `UUID`。
   - [`core.UserManager`](core/user_manager.go) 同时维护 `id`、`UUID`、`Password` 与 `Name` 到 `"<id>"` 的映射，确保无论内核在会话上附带的是用户名、UUID 还是密码，都能准确归集到同一用户。
2. **两阶段增量上报 (`SnapshotDelta` -> `CommitSnapshot`)**：
   - [`panelapi.Syncer`](panelapi/sync.go) 每次同步时先调用 `SnapshotDelta()` 读取自上次已确认游标以来的增量字节数 `[up_bytes, down_bytes]`。
   - **只有当面板 `PushTraffic` 接口返回 HTTP 2xx 成功后**，才会调用 `CommitSnapshot()` 推进已提交游标；若网络抖动或面板报错，未提交的流量会自动保留到下一轮重试，**绝不丢账、绝不重复扣费**。
3. **本地 `/stats` 与 `/health` 接口格式**：
   ```bash
   # 查询累积总流量（不重置）
   curl --unix-socket /tmp/mini-xray-agent.sock http://localhost/stats
   # 查询自上次游标以来的增量流量
   curl --unix-socket /tmp/mini-xray-agent.sock "http://localhost/stats?delta=1"
   # 健康检查（返回 200 OK "ok"）
   curl --unix-socket /tmp/mini-xray-agent.sock http://localhost/health
   ```
   `/stats` 返回 JSON 格式为 `{ "<inboundTag>": { "<id>": [<up_bytes>, <down_bytes>] } }`。

---

## 测试验证

修改任何代码后，请运行全量单元测试与构建矩阵自检：

```bash
go test -v ./...
./scripts/build.sh all
```
