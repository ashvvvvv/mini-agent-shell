# mini-xray-agent

提取自 `mini-sb-agent` 的超轻量外置控制与统计壳（Shell），将底层转发内核替换为 **`xray-core`**，并通过清晰的接口边界实现**外壳与核心低耦合、极低内存占用**。

---

## 核心特性

1. **外壳与内核低耦合设计 (`core.Engine` 抽象边界)**
   - 外置壳（[`counter/`](counter/)、[`panelapi/`](panelapi/)、[`core/`](core/)、[`cmd/mini-xray-agent/`](cmd/mini-xray-agent/)）**零 `xray-core` 依赖**、**零 `net/http` 依赖**，完全使用 Go 标准库实现原子流量统计、双层双向令牌桶限速、Xboard UniProxy 面板同步与本地 `/stats` Socket 服务。
   - 内核适配层（[`core/xray/`](core/xray/)）不魔改、不复制上游 `DefaultDispatcher` 源码，也不引入臃肿的 `infra/conf` 全量配置包，而是直接构造 Protobuf 配置并用轻量 [`HookedDispatcher`](core/xray/dispatcher.go) 包装上游 Dispatcher，实现零侵入的流量统计与双向限速。

2. **完整支持 Xray 新版协议与加密改动**
   - **VLESS 入站**：
     - 支持 `REALITY`（含新版后量子签名种子 `mldsa65Seed`、`dest`、`xver`、`shortIds`）与 `xtls-rprx-vision` 流控（自动在 `HookedDispatcher` 中设置 `CanSpliceCopy = 3`，防止底层裸 Socket Splice 绕过外置流量统计与限速）。
     - 支持 Xray 原生 **VLESS Encryption (`mlkem768x25519plus`)** 后量子密钥交换加密（自动解析 Xboard 下发的 `encryption` + `encryption_settings` 组合或完整 `decryption` 字符串，支持 `native` / `xorpub` / `random` 模式、0-RTT Ticket 与 Padding）。
   - **Hysteria2 入站**：
     - 使用 `xray-core` 原生 `hysteria` v2 入站与传输层，支持 `salamander` UDP 混淆（`finalmask.udp`）以及 `brutal` / `force-brutal` 拥塞控制参数（`finalmask.quicParams`）。
   - **Direct & Shadowsocks 出站**：
     - 支持 `freedom`（直连）、`blackhole`（阻断）以及 `shadowsocks`（传统 AEAD 与 `2022-blake3-*` SS2022），支持单进程多节点按 `inboundTag -> outboundTag` 独立路由隔离。

3. **热更新与双向独立令牌桶限速**
   - **增量用户热更新**：面板轮询仅对比认证信息增量（`core.UserChanges`），调用 Xray `vless` / `hysteria` 的 `AddUser` / `RemoveUser`，未变更用户及仅修改限速的用户**不断开现有连接**。
   - **双层双向限速**：支持节点级共享限速（`-node-rate-mbps`）+ 用户级独立限速（面板 `speed_limit`），上下行（RX/TX）各自拥有独立令牌桶，下载跑满不会饿死上传 ACK。

---

## 目录结构

```text
.
├── cmd/mini-xray-agent/      # CLI 入口、统计 Socket 服务、拓扑面板协调器、运行时诊断
├── core/                     # 与内核无关的 Engine 接口、TrafficHook、UserManager 与增量对比
│   └── xray/                 # Xray-core 适配层（HookedDispatcher、按标签裁剪的 Protobuf 构造器、热更新）
├── counter/                  # 纯标准库 atomic 流量计数器与双向令牌桶限速器
├── panelapi/                 # 纯标准库 HTTP/1.1 面板客户端 (minhttp)、Xboard 配置解析与拓扑校验
├── scripts/build.sh          # 主构建 + 6 变体条件编译矩阵脚本
└── topology.example.json     # 多节点独立出站拓扑示例
```

---

## 编译与六变体裁剪矩阵

由于 [`core/xray/`](core/xray/) 不依赖 `xray-core/infra/conf` 单体包，条件编译标签可以**真正从二进制和内存中剔除未启用的协议与传输层依赖**（例如仅编译 `with_vless` 时不会链接 `quic-go`、`hysteria`、`shadowsocks` 等）：

```bash
# 全协议默认构建（包含 VLESS + Reality + ML-KEM-768 + Hysteria2 + Shadowsocks 出站）
go build -trimpath -ldflags="-s -w" -o mini-xray-agent ./cmd/mini-xray-agent

# 仅 VLESS + Direct
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless' -o build/vless-direct ./cmd/mini-xray-agent

# 仅 VLESS + Shadowsocks 出站
go build -trimpath -ldflags="-s -w" -tags 'minimal with_vless with_shadowsocks_outbound' -o build/vless-ss ./cmd/mini-xray-agent

# 仅 Hysteria2 + Direct
go build -trimpath -ldflags="-s -w" -tags 'minimal with_hysteria2' -o build/hy2-direct ./cmd/mini-xray-agent

# 仅 Hysteria2 + Shadowsocks 出站
go build -trimpath -ldflags="-s -w" -tags 'minimal with_hysteria2 with_shadowsocks_outbound' -o build/hy2-ss ./cmd/mini-xray-agent

# 查看当前二进制编译进去的能力集
./mini-xray-agent capabilities
```

---

## 快速使用

### 1. 从 Xboard 面板生成 Xray 配置并启动（单节点 / 双节点）

```bash
./mini-xray-agent xboard-generate-config \
  --panel-url https://panel.example.com \
  --panel-token YOUR_TOKEN \
  --node-mode both \
  --vless-node-id 21 \
  --hy2-node-id 22 \
  --out config.json

./mini-xray-agent \
  -config config.json \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN \
  -panel-node-id 21 \
  -panel-node-type vless \
  -panel-hy2-node-id 22 \
  -panel-hy2-node-type hysteria \
  -node-rate-mbps 500 \
  -scavenge-every 30s
```

### 2. 多节点独立出站拓扑模式 (`-topology`)

```bash
./mini-xray-agent \
  -topology topology.example.json \
  -config config.generated.json \
  -panel-url https://panel.example.com \
  -panel-token YOUR_TOKEN
```

### 3. 查询外置流量统计与健康状态

```bash
# Unix Socket
curl --unix-socket /tmp/mini-xray-agent.sock http://localhost/stats
curl --unix-socket /tmp/mini-xray-agent.sock "http://localhost/stats?delta=1"
curl --unix-socket /tmp/mini-xray-agent.sock http://localhost/health
```
