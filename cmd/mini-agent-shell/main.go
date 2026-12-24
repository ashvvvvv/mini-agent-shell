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

	_ "mini-agent-shell/adapter/mita"
	_ "mini-agent-shell/adapter/singbox"
	"mini-agent-shell/adapter/ssh"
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
		} else if u.User.Username() != "" {
			u.User = url.User("***")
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
	mu     sync.Mutex
	last   time.Time
	minGap time.Duration
	pollFn func(context.Context) error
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
	stopClose := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopClose()
	defer ln.Close()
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

func runExportHostKey(args []string) int {
	fs := flag.NewFlagSet("export-hostkey", flag.ContinueOnError)
	key := fs.String("key", "", "Ed25519 host key file")
	publicOnly := fs.Bool("public-only", false, "omit private material")
	if fs.Parse(args) != nil || *key == "" {
		fs.Usage()
		return 2
	}
	out, err := ssh.ExportHostKey(*key)
	if err != nil {
		log.Print(err)
		return 1
	}
	if *publicOnly {
		out.PrivateKeyPEM = ""
	}
	if err = json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

var errReload = errors.New("reload requested")

// One signal receiver lets systemd distinguish an explicit reload from a stop.
func signalContext(signals <-chan os.Signal) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(context.Background())
	go func() {
		select {
		case sig := <-signals:
			if sig == syscall.SIGHUP {
				cancel(errReload)
			} else {
				cancel(nil)
			}
		case <-ctx.Done():
		}
	}()
	return ctx, func() { cancel(nil) }
}
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "export-hostkey":
			os.Exit(runExportHostKey(os.Args[2:]))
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
	upstream := flag.String("upstream", "", "egress upstream: empty/direct, socks5://[user:pass@]host:port, or ss://method:password@host:port for chained multi-hop egress")
	egressUserPassthrough := flag.Bool("egress-user-passthrough", false, "enable per-UUID auth, accounting, live rate limiting & instant kick in local SOCKS5 egress proxy (native zero-patch on xray & singbox; injects $USER for patched mita)")
	api := flag.String("api", "unix:/tmp/mini-agent-shell.sock", "local read-only stats API listen addr; empty disables; supports unix:/path.sock")
	stateFile := flag.String("state-file", "", "traffic state path (optional in V1, defaults to outbox.json in -state-dir in V2)")
	users := flag.String("users", "", "local neutral user map json for dynamic protocol users")
	panelURL := flag.String("panel-url", "", "Panel API base URL; empty disables panel sync")
	panelToken := flag.String("panel-token", "", "Panel API node token")
	panelNodeID := flag.String("panel-node-id", "", "Panel API node id")
	panelNodeType := flag.String("panel-node-type", "", "Panel API node type; empty uses adapter default")
	panelHY2NodeID := flag.String("panel-hy2-node-id", "", "Panel API secondary HY2 node id for dual-node installs")
	panelHY2NodeType := flag.String("panel-hy2-node-type", "hysteria", "Panel API secondary HY2 node type")
	panelEvery := flag.Duration("panel-every", time.Minute, "Panel API sync interval")
	topologyPath := flag.String("topology", "", "topology json path; enables multi-node mode")
	topologyAttach := flag.Bool("topology-attach", false, "attach to an existing external core and use its base config instead of generating a new one")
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
	memLimitMB := flag.Int("mem-limit-mb", 64, "Go runtime soft memory limit (GOMEMLIMIT) in MiB; 0 disables")
	gcPercent := flag.Int("gc-percent", 50, "Go GC target percentage (GOGC); 0 keeps Go default")
	var v2 v2Options
	flag.BoolVar(&v2.enabled, "panel-v2", false, "use the V2 agent control plane")
	flag.StringVar(&v2.uid, "agent-uid", "", "V2 agent identity")
	flag.StringVar(&v2.bootstrap, "bootstrap-token", "", "one-time enrollment token")
	flag.StringVar(&v2.envFile, "env-file", "", "agent token environment file (defaults to agent.env in state-dir)")
	flag.StringVar(&v2.dir, "state-dir", ".", "V2 persistent state directory")
	flag.DurationVar(&v2.retention, "ring-retention", panelapi.DefaultRingRetention, "confirmed traffic retention")
	flag.DurationVar(&v2.poll, "poll-every", 10*time.Second, "local counter sampling interval")
	flag.BoolVar(&v2.retry, "retry-topology", false, "clear the topology failure lock at startup")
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

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	ctx, stop := signalContext(signals)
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

	if v2.enabled {
		v2.driver = driver
		v2.url = *panelURL
		v2.token = *panelToken
		v2.file = resolveStateFilePath(*stateFile)
		v2.api = *api
		v2.cert = *topologyCert
		v2.key = *topologyKey
		v2.attach = *topologyAttach
		v2.every = *panelEvery
		v2.opts = core.AttachOptions{ConfigPath: *config, BinaryPath: *coreBin, APIAddr: *coreAPI, ExecStart: *execStart}
		v2.egress = egress.Options{ListenAddr: *egressListen, UpstreamURL: *upstream, RequireAuth: true, AllowDynamicUsers: *egressUserPassthrough, AccountDynamicUsers: *egressUserPassthrough}
		code, err := runV2(ctx, v2)
		if err != nil {
			log.Print(err)
		}
		os.Exit(code)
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

	// Serialize counter-source reads, including V1 on-demand stats scrapes.
	var pollMu sync.Mutex
	pollStats := func(ctx context.Context) error {
		pollMu.Lock()
		defer pollMu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		return engine.PollStats(ctx)
	}
	if *api != "" {
		poller := &statsPoller{minGap: time.Second, pollFn: pollStats}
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
			dual := []panelapi.NodeSpec{{NodeID: *panelNodeID, NodeType: resolvedNodeType, Tag: resolvedInboundTag}, {NodeID: *panelHY2NodeID, NodeType: *panelHY2NodeType, Tag: "hy2-in"}}
			panel = newTopologyPanel(*panelURL, *panelToken, dual, func(byNode map[string][]panelapi.User) error {
				return userManager.ApplyEngineByInbound(engine, groupNodeUsers(dual, byNode))
			})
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
			BeforeSnapshot: pollStats,
			Snapshot:       h.SnapshotDelta,
			Commit:         h.CommitSnapshot,
			PersistPending: persistFn,
			Users:          newPanelUsersCallback(*topologyPath != "" || *panelHY2NodeID != "", userManager, h, engine),
			Every:          *panelEvery,
			PollEvery:      v2.poll,
		}
		syncerDone = syncer.Start(ctx)
	}

	if checkpoint != nil && syncer == nil {
		interval := v2.poll
		if interval <= 0 {
			interval = 10 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-ticker.C:
				if err := pollStats(ctx); err != nil {
					log.Print(err)
				}
				if err := checkpoint.Save(h.SnapshotDelta()); err != nil {
					log.Print(err)
				}
			}
		}
	}
	<-ctx.Done()
	if syncerDone != nil {
		<-syncerDone
	}
	if egressSrv != nil {
		egressSrv.Drain()
	}
	if driver.Name() != "ssh" {
		finalCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := pollStats(finalCtx); err != nil {
			log.Printf("final sample: %v", err)
		}
		cancel()
		if syncer != nil {
			syncer.BeforeSnapshot = nil
		}
	}
	if syncer != nil && driver.Name() != "ssh" {
		syncer.SavePending()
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
	if errors.Is(context.Cause(ctx), errReload) {
		os.Exit(75)
	}
}
