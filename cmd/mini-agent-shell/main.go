package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "mini-agent-shell/adapter/hysteria"
	_ "mini-agent-shell/adapter/mita"
	_ "mini-agent-shell/adapter/singbox"
	_ "mini-agent-shell/adapter/ssh"
	_ "mini-agent-shell/adapter/xray"
	"mini-agent-shell/core"
	"mini-agent-shell/egress"
	"mini-agent-shell/panelapi"
)

func loadLocalUsers(path string) ([]panelapi.User, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return panelapi.ParseUsers(data)
}

func redactUpstreamURL(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "direct") {
		return "direct"
	}
	u, err := url.Parse(v)
	if err != nil {
		return "<invalid>"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "***")
		}
	}
	return u.String()
}

func resolveStateFilePath(flagVal string) string {
	v := strings.TrimSpace(flagVal)
	if v == "" || strings.EqualFold(v, "none") || v == "-" {
		return ""
	}
	return v
}

// statsPoller debounces on-demand PollStats calls from /stats queries so rapid
// local scrapes do not spawn redundant external CLI/API calls.
type statsPoller struct {
	mu      sync.Mutex
	last    time.Time
	minGap  time.Duration
	pollFn  func(context.Context) error
}

func (p *statsPoller) Poll(ctx context.Context) {
	if p == nil || p.pollFn == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.last) < p.minGap {
		return
	}
	pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := p.pollFn(pollCtx); err != nil {
		log.Printf("poll external stats: %v", err)
		return
	}
	p.last = time.Now()
}

// serveStats serves the local stats API with a hand-rolled HTTP/1.1 responder.
// net/http is deliberately not used to avoid dragging the HTTP/2 server
// machinery and init allocations into the sidecar binary.
func serveStats(ctx context.Context, listen string, h *core.TrafficHook, poller *statsPoller) error {
	var ln net.Listener
	var err error
	if strings.HasPrefix(listen, "unix:") {
		path := strings.TrimPrefix(listen, "unix:")
		_ = os.Remove(path)
		ln, err = net.Listen("unix", path)
		if err == nil {
			_ = os.Chmod(path, 0o600)
		}
	} else {
		ln, err = net.Listen("tcp", listen)
	}
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	log.Println("stats api", listen)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			request, err := readHTTPRequest(conn)
			if err != nil {
				return
			}
			var status, contentType, body string
			switch {
			case strings.HasPrefix(request.target, "/stats"):
				if strings.Contains(request.target, "reset=") {
					status, contentType, body = "403 Forbidden", "text/plain", "stats reset is disabled; stats API is read-only"
					break
				}
				poller.Poll(ctx)
				delta := strings.Contains(request.target, "delta=1")
				var payload any
				if delta {
					payload = h.SnapshotDelta()
				} else {
					payload = h.Snapshot(false)
				}
				data, err := json.Marshal(payload)
				if err != nil {
					status, contentType, body = "500 Internal Server Error", "text/plain", err.Error()
				} else {
					status, contentType, body = "200 OK", "application/json", string(data)
				}
			case strings.HasPrefix(request.target, "/health"):
				status, contentType, body = "200 OK", "text/plain", "ok"
			default:
				status, contentType, body = "404 Not Found", "text/plain", "not found"
			}
			response := "HTTP/1.1 " + status + "\r\nContent-Type: " + contentType +
				"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
			_, _ = conn.Write([]byte(response))
		}(conn)
	}
}

type httpRequestLine struct {
	target string
}

func readHTTPRequest(conn net.Conn) (httpRequestLine, error) {
	reader := bufio.NewReaderSize(conn, 4096)
	var line string
	total := 0
	for {
		chunk, err := reader.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			return httpRequestLine{}, errors.New("request line too long")
		}
		if err != nil {
			return httpRequestLine{}, err
		}
		total += len(chunk)
		if total > 16<<10 {
			return httpRequestLine{}, errors.New("request too large")
		}
		if line == "" {
			line = string(chunk)
		}
		if strings.TrimSpace(string(chunk)) == "" {
			break
		}
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return httpRequestLine{}, errors.New("malformed request")
	}
	return httpRequestLine{target: fields[1]}, nil
}

func newPanelUsersCallback(topologyMode bool, users *core.UserManager, hook *core.TrafficHook, engine core.Engine) func([]panelapi.User) error {
	if topologyMode {
		return func([]panelapi.User) error {
			hook.RemoveAbsent(users.ActiveIDs())
			return nil
		}
	}
	return func(list []panelapi.User) error {
		if err := users.ApplyEngine(engine, list); err != nil {
			return err
		}
		hook.RemoveAbsent(users.ActiveIDs())
		return nil
	}
}

func groupNodeUsers(nodes []panelapi.NodeSpec, usersByNode map[string][]panelapi.User) map[string][]panelapi.User {
	out := make(map[string][]panelapi.User, len(nodes))
	for _, node := range nodes {
		out[node.InboundTag()] = usersByNode[node.Key()]
	}
	return out
}

// resolvePanelVLESSFlows performs a best-effort lookup of Xboard/UniProxy node
// configs in attach mode so VLESS inbounds inherit the panel's authoritative
// `flow` (e.g. "xtls-rprx-vision", "xtls-rprx-vision-udp443", or explicit "")
// even when attaching without `-config` or with empty `clients: []`.
func resolvePanelVLESSFlows(
	ctx context.Context,
	panelURL, panelToken string,
	topologyNodes []panelapi.NodeSpec,
	topologyAttach bool,
	panelNodeID, resolvedNodeType, resolvedInboundTag string,
) (map[string]core.FlowOverride, core.FlowOverride) {
	if strings.TrimSpace(panelURL) == "" || strings.TrimSpace(panelToken) == "" {
		return nil, core.FlowOverride{}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var inboundFlows map[string]core.FlowOverride
	var defaultFlow core.FlowOverride

	if len(topologyNodes) > 0 {
		if !topologyAttach {
			return nil, core.FlowOverride{}
		}
		for _, node := range topologyNodes {
			if node.PanelNodeType() != "vless" {
				continue
			}
			cfg, err := panelapi.NewNodeClient(panelURL, panelToken, node).FetchNodeConfig(fetchCtx)
			if err != nil {
				log.Printf("fetch panel config for %s (using core metadata fallback): %v", node.Key(), err)
				continue
			}
			if cfg.FlowDefined || strings.TrimSpace(cfg.Flow) != "" {
				if inboundFlows == nil {
					inboundFlows = make(map[string]core.FlowOverride)
				}
				inboundFlows[node.InboundTag()] = core.FlowOverride{
					Flow: strings.TrimSpace(cfg.Flow),
					Set:  true,
				}
			}
		}
		return inboundFlows, defaultFlow
	}

	if strings.TrimSpace(panelNodeID) != "" && core.NormalizeNodeMode(resolvedNodeType) == "vless" {
		cfg, err := panelapi.NewClient(panelURL, panelToken, panelNodeID, "vless").FetchNodeConfig(fetchCtx)
		if err != nil {
			log.Printf("fetch panel config for vless:%s (using core metadata fallback): %v", panelNodeID, err)
			return nil, core.FlowOverride{}
		}
		if cfg.FlowDefined || strings.TrimSpace(cfg.Flow) != "" {
			defaultFlow = core.FlowOverride{
				Flow: strings.TrimSpace(cfg.Flow),
				Set:  true,
			}
			if resolvedInboundTag != "" {
				inboundFlows = map[string]core.FlowOverride{
					resolvedInboundTag: defaultFlow,
				}
			}
		}
	}
	return inboundFlows, defaultFlow
}

func runCapabilities(args []string) int {
	fs := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	coreName := fs.String("core", "mita", "external core adapter name")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	driver, err := core.GetDriver(*coreName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(driver.Capabilities()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func runXboardGenerateConfig(args []string) int {
	fs := flag.NewFlagSet("xboard-generate-config", flag.ContinueOnError)
	coreName := fs.String("core", "mita", "external core adapter name")
	var opts core.XboardGenerateOptions
	fs.StringVar(&opts.PanelURL, "panel-url", "", "Panel API base URL")
	fs.StringVar(&opts.PanelToken, "panel-token", "", "Panel API node token")
	fs.StringVar(&opts.PanelNodeID, "panel-node-id", "", "Panel API node id for single-node mode")
	fs.StringVar(&opts.PanelNodeType, "panel-node-type", "", "deprecated; use --node-mode")
	fs.StringVar(&opts.NodeMode, "node-mode", "", "node mode: mieru, vless, hy2, both, anytls, ssh (default follows --core)")
	fs.StringVar(&opts.VLESSNodeID, "vless-node-id", "", "VLESS node id; default uses --panel-node-id")
	fs.StringVar(&opts.HY2NodeID, "hy2-node-id", "", "HY2 node id; default uses --panel-node-id")
	fs.StringVar(&opts.MieruNodeID, "mieru-node-id", "", "Mieru node id; default uses --panel-node-id")
	fs.StringVar(&opts.AnyTLSNodeID, "anytls-node-id", "", "AnyTLS node id; default uses --panel-node-id")
	fs.StringVar(&opts.SSHNodeID, "ssh-node-id", "", "SSH node id; default uses --panel-node-id")
	fs.StringVar(&opts.Out, "out", "config.generated.json", "output core config path")
	fs.StringVar(&opts.NodeTypeOutPath, "node-type-out", "", "optional file to write selected node mode")
	fs.StringVar(&opts.CertPath, "cert", "", "TLS certificate path; default is cert.pem next to --out")
	fs.StringVar(&opts.KeyPath, "key", "", "TLS private key path; default is key.pem next to --out")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if opts.PanelURL == "" || opts.PanelToken == "" || opts.Out == "" {
		fmt.Fprintln(os.Stderr, "missing required --panel-url/--panel-token/--out")
		return 2
	}
	driver, err := core.GetDriver(*coreName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if opts.NodeMode == "" && opts.PanelNodeType != "" {
		opts.NodeMode = core.NormalizeNodeMode(opts.PanelNodeType)
	}
	if opts.NodeMode == "" {
		opts.NodeMode = core.NormalizeNodeMode(driver.DefaultNodeType())
	}
	mode, err := core.GenerateXboardConfig(context.Background(), driver, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("generated %s (core=%s, node_mode=%s)\n", opts.Out, driver.Name(), mode)
	return 0
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "xboard-generate-config":
			os.Exit(runXboardGenerateConfig(os.Args[2:]))
		case "capabilities":
			os.Exit(runCapabilities(os.Args[2:]))
		case "adapters":
			for _, name := range core.DriverNames() {
				fmt.Println(name)
			}
			return
		}
	}

	coreName := flag.String("core", "mita", "external/native adapter name (e.g. mita, xray, singbox, hysteria, ssh)")
	coreBin := flag.String("core-bin", "", "path to existing official binary on the host; empty uses adapter default (e.g. mita, xray, sing-box, hysteria)")
	coreAPI := flag.String("core-api", "", "optional external core control API address (e.g. 127.0.0.1:10085 for xray, 127.0.0.1:9999 for hysteria)")
	execStart := flag.String("exec-start", "", "optional command to start the external binary if not managed by systemd")
	config := flag.String("config", "", "optional base config file; empty adopts the running core's live config in attach mode (singbox defaults to /etc/sing-box/config.json)")
	inboundTag := flag.String("inbound-tag", "", "optional inbound tag filter/override for traffic stats attribution")
	egressListen := flag.String("egress-listen", "", "local SOCKS5 egress control proxy listen addr (auto-enabled on 127.0.0.1:0 when -node-rate-mbps, -upstream, or -egress-user-passthrough is set)")
	upstream := flag.String("upstream", "", "egress upstream: empty/direct or socks5://[user:pass@]host:port for chained multi-hop egress")
	egressUserPassthrough := flag.Bool("egress-user-passthrough", false, "enable per-UUID auth, accounting, live rate limiting & instant kick in local SOCKS5 egress proxy (native zero-patch on xray & singbox; injects $USER for patched mita)")
	api := flag.String("api", "unix:/tmp/mini-agent-shell.sock", "local read-only stats API listen addr; empty disables; supports unix:/path.sock")
	stateFile := flag.String("state-file", "", "optional path to persist uncommitted traffic deltas across crashes (disabled by default to keep sidecar stateless)")
	users := flag.String("users", "", "local neutral user map json for dynamic protocol users")
	panelURL := flag.String("panel-url", "", "Panel API base URL; empty disables panel sync")
	panelToken := flag.String("panel-token", "", "Panel API node token")
	panelNodeID := flag.String("panel-node-id", "", "Panel API node id")
	panelNodeType := flag.String("panel-node-type", "", "Panel API node type; empty uses adapter default")
	panelHY2NodeID := flag.String("panel-hy2-node-id", "", "Panel API secondary HY2 node id for dual-node installs")
	panelHY2NodeType := flag.String("panel-hy2-node-type", "hysteria", "Panel API secondary HY2 node type")
	panelEvery := flag.Duration("panel-every", time.Minute, "Panel API sync interval")
	topologyPath := flag.String("topology", "", "topology json path; enables multi-node mode")
	topologyAttach := flag.Bool("topology-attach", false, "topology mode: attach to an existing external core config/API without regenerating -config")
	topologyCert := flag.String("cert", "", "topology mode: TLS certificate path")
	topologyKey := flag.String("key", "", "topology mode: TLS private key path")
	nodeRateMbps := flag.Int("node-rate-mbps", 0, "shared node rate limit in Mbps enforced via local SOCKS5 egress proxy; 0 disables")
	hy2UpMbps := flag.Int("hy2-up-mbps", 0, "optional Hysteria2 upload bandwidth override in Mbps")
	hy2DownMbps := flag.Int("hy2-down-mbps", 0, "optional Hysteria2 download bandwidth override in Mbps")
	hy2IgnoreClientBandwidth := flag.Bool("hy2-ignore-client-bandwidth", false, "force Hysteria2 server bandwidth")
	hy2BrutalDebug := flag.Bool("hy2-brutal-debug", false, "enable Hysteria2 Brutal debug logging")
	debugRuntimeLog := flag.String("debug-runtime-log", "", "optional CSV path for runtime/cgroup diagnostics")
	debugRuntimeEvery := flag.Duration("debug-runtime-every", time.Second, "runtime diagnostics sampling interval")
	scavengeEvery := flag.Duration("scavenge-every", 0, "periodically return free heap pages to the OS; 0 disables")
	procs := flag.Int("procs", 1, "Go GOMAXPROCS thread limit (0 keeps Go default NumCPU; overridden by GOMAXPROCS env)")
	memLimitMB := flag.Int("mem-limit-mb", 32, "Go runtime soft memory limit (GOMEMLIMIT) in MiB; 0 disables")
	gcPercent := flag.Int("gc-percent", 50, "Go GC target percentage (GOGC); 0 keeps Go default")
	flag.Parse()

	if *procs > 0 && os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(*procs)
	}
	if *gcPercent > 0 && os.Getenv("GOGC") == "" {
		debug.SetGCPercent(*gcPercent)
	}
	if *memLimitMB > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(int64(*memLimitMB) << 20)
	}

	driver, err := core.GetDriver(*coreName)
	if err != nil {
		log.Fatal(err)
	}
	caps := driver.Capabilities()
	resolvedNodeType := strings.TrimSpace(*panelNodeType)
	if resolvedNodeType == "" {
		resolvedNodeType = driver.DefaultNodeType()
	}
	resolvedInboundTag := strings.TrimSpace(*inboundTag)
	if resolvedInboundTag == "" {
		resolvedInboundTag = driver.DefaultInboundTag()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := startRuntimeDebugLogger(ctx, *debugRuntimeLog, *debugRuntimeEvery); err != nil {
		log.Fatal(err)
	}
	if *scavengeEvery > 0 {
		go func() {
			ticker := time.NewTicker(*scavengeEvery)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					debug.FreeOSMemory()
				}
			}
		}()
	}

	var topology panelapi.Topology
	var topologyNodes []panelapi.NodeSpec
	configPath := *config
	if *topologyPath != "" {
		loaded, err := panelapi.LoadTopology(*topologyPath)
		if err != nil {
			log.Fatal(err)
		}
		topology = loaded
		topologyNodes = loaded.Nodes
		if *panelURL == "" || *panelToken == "" {
			log.Fatal("-topology requires -panel-url and -panel-token")
		}
		if *topologyAttach {
			log.Printf("topology attach mode (%s): %d node(s), preserving existing external core config", driver.Name(), len(topologyNodes))
		} else {
			if err := core.ValidateTopologyCapabilities(loaded, caps); err != nil {
				log.Fatal(err)
			}
			if configPath == "" {
				configPath = "config.generated.json"
			}
			if err := core.GenerateTopologyConfig(ctx, driver, *panelURL, *panelToken, topology, configPath, *topologyCert, *topologyKey); err != nil {
				log.Fatal(err)
			}
			log.Printf("topology mode (%s): %d node(s), config generated at %s", driver.Name(), len(topologyNodes), configPath)
		}
	}

	userManager := core.NewUserManagerWithOptions(*nodeRateMbps, caps.UserRateLimit)
	h := core.NewTrafficHook(userManager)

	var checkpoint *core.TrafficCheckpoint
	if resolvedState := resolveStateFilePath(*stateFile); resolvedState != "" {
		checkpoint = core.NewTrafficCheckpoint(resolvedState)
		if restored, err := checkpoint.Load(h); err != nil {
			log.Printf("load traffic checkpoint %s warning: %v", resolvedState, err)
		} else if restored > 0 {
			log.Printf("restored %d pending traffic entry(s) from checkpoint %s", restored, resolvedState)
		}
	}

	// Start pure-stdlib local SOCKS5 egress control & rate-limiting hub when
	// node rate limiting, chained upstream, per-UUID passthrough, or explicit
	// -egress-listen is requested. For sing-box, per-UUID passthrough is
	// auto-enabled unless SINGBOX_ALLOW_UNACCOUNTED=1 is explicitly set, because
	// official sing-box lacks reliable per-user stats across SIGHUP.
	effectiveUserPassthrough := *egressUserPassthrough
	if driver.Name() == "singbox" && !effectiveUserPassthrough && strings.TrimSpace(os.Getenv("SINGBOX_ALLOW_UNACCOUNTED")) != "1" {
		effectiveUserPassthrough = true
		log.Printf("singbox: auto-enabling local SOCKS5 per-UUID egress passthrough for zero-loss TCP/UDP accounting, rate limiting, and instant kick")
	}

	var egressSrv *egress.Server
	var egressEndpoint *core.EgressEndpoint
	if *nodeRateMbps > 0 || strings.TrimSpace(*egressListen) != "" || strings.TrimSpace(*upstream) != "" || effectiveUserPassthrough {
		listen := strings.TrimSpace(*egressListen)
		if listen == "" {
			listen = "127.0.0.1:0"
		}
		egressSrv, err = egress.StartServer(egress.Options{
			ListenAddr:          listen,
			UpstreamURL:         *upstream,
			RequireAuth:         true,
			AllowDynamicUsers:   effectiveUserPassthrough,
			AccountDynamicUsers: effectiveUserPassthrough,
			InboundTag:          resolvedInboundTag,
			AccountTraffic:      false, // static mode relies on core adapter's PollStats; dynamic mode uses AccountDynamicUsers
		}, h)
		if err != nil {
			log.Fatal(err)
		}
		egressEndpoint = egressSrv.Endpoint()
		log.Printf("local egress socks5 hub listening on %s (upstream=%s node_rate_mbps=%d user_passthrough=%v)",
			egressSrv.Addr(), redactUpstreamURL(*upstream), *nodeRateMbps, effectiveUserPassthrough)
	}

	inboundFlows, defaultVLESSFlow := resolvePanelVLESSFlows(
		ctx, *panelURL, *panelToken, topologyNodes, *topologyAttach,
		*panelNodeID, resolvedNodeType, resolvedInboundTag,
	)

	hy2TuningEnabled := *hy2UpMbps > 0 || *hy2DownMbps > 0 || *hy2IgnoreClientBandwidth || *hy2BrutalDebug
	engine, err := driver.NewEngine(core.AttachOptions{
		ConfigPath:  configPath,
		BinaryPath:  *coreBin,
		APIAddr:     *coreAPI,
		ExecStart:   *execStart,
		InboundTag:  strings.TrimSpace(*inboundTag),
		EgressProxy: egressEndpoint,
		HY2Tuning: core.HY2Tuning{
			Enabled:               hy2TuningEnabled,
			UpMbps:                *hy2UpMbps,
			DownMbps:              *hy2DownMbps,
			IgnoreClientBandwidth: *hy2IgnoreClientBandwidth,
			BrutalDebug:           *hy2BrutalDebug,
		},
		InboundFlows:     inboundFlows,
		DefaultVLESSFlow: defaultVLESSFlow,
	}, h)
	if err != nil {
		if egressSrv != nil {
			_ = egressSrv.Close()
		}
		log.Fatal(err)
	}

	if err := engine.Start(); err != nil {
		if egressSrv != nil {
			_ = egressSrv.Close()
		}
		log.Fatal(err)
	}
	discoveredTags := engine.InboundTags()
	if len(discoveredTags) == 1 && egressSrv != nil {
		egressSrv.SetInboundTag(discoveredTags[0])
	}
	log.Printf("attached to external core=%s inbounds=%v", driver.Name(), discoveredTags)

	if *api != "" {
		poller := &statsPoller{minGap: time.Second, pollFn: engine.PollStats}
		go func() {
			if err := serveStats(ctx, *api, h, poller); err != nil && ctx.Err() == nil {
				log.Println(err)
			}
		}()
	}

	if *users != "" {
		localUsers, err := loadLocalUsers(*users)
		if err != nil {
			log.Fatal(err)
		}
		if err := userManager.ApplyEngine(engine, localUsers); err != nil {
			log.Fatal(err)
		}
	}
	debug.FreeOSMemory()

	var panel panelapi.Panel
	if *topologyPath != "" {
		panel = newTopologyPanel(*panelURL, *panelToken, topologyNodes, func(byNode map[string][]panelapi.User) error {
			return userManager.ApplyEngineByInbound(engine, groupNodeUsers(topologyNodes, byNode))
		})
	} else if *panelURL != "" {
		primary := panelapi.NewClient(*panelURL, *panelToken, *panelNodeID, resolvedNodeType)
		if *panelHY2NodeID == "" && len(discoveredTags) == 1 {
			primary.InboundTag = discoveredTags[0]
		}
		if *panelHY2NodeID != "" {
			panel = panelapi.MultiPanel{Panels: []panelapi.Panel{
				primary,
				panelapi.NewClient(*panelURL, *panelToken, *panelHY2NodeID, *panelHY2NodeType),
			}}
		} else {
			panel = primary
		}
	} else if *users != "" {
		panel = panelapi.LocalUsers{Path: *users}
	}

	var syncer *panelapi.Syncer
	var syncerDone <-chan struct{}
	if panel != nil {
		var persistFn func(map[string]map[string][2]int64) error
		if checkpoint != nil {
			persistFn = checkpoint.Save
		}
		syncer = &panelapi.Syncer{
			Panel:          panel,
			BeforeSnapshot: engine.PollStats,
			Snapshot:       h.SnapshotDelta,
			Commit:         h.CommitSnapshot,
			PersistPending: persistFn,
			Users:          newPanelUsersCallback(*topologyPath != "", userManager, h, engine),
			Every:          *panelEvery,
		}
		syncerDone = syncer.Start(ctx)
	}

	if checkpoint != nil {
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if syncer != nil {
						// Serialize snapshot + persist under syncer.flushMu so a periodic
						// save can never overwrite a newer post-commit checkpoint (H-02).
						syncer.SavePending()
					} else if err := checkpoint.Save(h.SnapshotDelta()); err != nil {
						log.Printf("periodic checkpoint save warning: %v", err)
					}
				}
			}
		}()
	}

	<-ctx.Done()
	if syncerDone != nil {
		<-syncerDone
	}
	if err := engine.Close(); err != nil {
		log.Println(err)
	}
	if egressSrv != nil {
		_ = egressSrv.Close()
	}
	if syncer != nil {
		flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		syncer.FinalFlush(flushCtx)
		cancel()
	} else if checkpoint != nil {
		_ = checkpoint.Save(h.SnapshotDelta())
	}
}
