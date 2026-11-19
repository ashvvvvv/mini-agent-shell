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
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"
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

// serveStats serves the local stats API with a hand-rolled HTTP/1.1 responder.
// net/http is deliberately not used to avoid dragging the HTTP/2 server
// machinery and init allocations into the agent binary.
func serveStats(ctx context.Context, listen string, h *core.TrafficHook) error {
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
				reset := strings.Contains(request.target, "reset=1")
				delta := strings.Contains(request.target, "delta=1")
				var payload any
				if delta {
					payload = h.SnapshotDelta()
				} else {
					payload = h.Snapshot(reset)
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

func printCapabilities() {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(activeDriver.Capabilities()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runXboardGenerateConfig(args []string) int {
	defaultMode := "vless"
	if activeDriver.Name() == "mieru" {
		defaultMode = "mieru"
	}
	fs := flag.NewFlagSet("xboard-generate-config", flag.ContinueOnError)
	var opts core.XboardGenerateOptions
	fs.StringVar(&opts.PanelURL, "panel-url", "", "Panel API base URL")
	fs.StringVar(&opts.PanelToken, "panel-token", "", "Panel API node token")
	fs.StringVar(&opts.PanelNodeID, "panel-node-id", "", "Panel API node id for single-node mode")
	fs.StringVar(&opts.PanelNodeType, "panel-node-type", "", "deprecated; use --node-mode")
	fs.StringVar(&opts.NodeMode, "node-mode", defaultMode, "node mode: vless, hy2, both, mieru")
	fs.StringVar(&opts.VLESSNodeID, "vless-node-id", "", "VLESS Reality node id; default uses --panel-node-id")
	fs.StringVar(&opts.HY2NodeID, "hy2-node-id", "", "HY2 node id; default uses --panel-node-id")
	fs.StringVar(&opts.MieruNodeID, "mieru-node-id", "", "Mieru node id; default uses --panel-node-id")
	fs.StringVar(&opts.Out, "out", "config.generated.json", "output core config path")
	fs.StringVar(&opts.NodeTypeOutPath, "node-type-out", "", "optional file to write selected node mode")
	fs.StringVar(&opts.CertPath, "cert", "", "HY2 certificate path; default is cert.pem next to --out")
	fs.StringVar(&opts.KeyPath, "key", "", "HY2 private key path; default is key.pem next to --out")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if opts.PanelURL == "" || opts.PanelToken == "" || opts.Out == "" {
		fmt.Fprintln(os.Stderr, "missing required --panel-url/--panel-token/--out")
		return 2
	}
	if opts.NodeMode == "" && opts.PanelNodeType != "" {
		opts.NodeMode = core.NormalizeNodeMode(opts.PanelNodeType)
	}
	if opts.NodeMode == "" {
		opts.NodeMode = defaultMode
	}
	mode, err := core.GenerateXboardConfig(context.Background(), activeDriver, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("generated %s for node_mode=%s\n", opts.Out, mode)
	return 0
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "xboard-generate-config":
			os.Exit(runXboardGenerateConfig(os.Args[2:]))
		case "capabilities":
			printCapabilities()
			return
		}
	}

	defaultPanelNodeType := "vless"
	if activeDriver.Name() == "mieru" {
		defaultPanelNodeType = "mieru"
	}
	config := flag.String("config", "config.json", "core config path")
	api := flag.String("api", "unix:/tmp/mini-xray-agent.sock", "local stats API listen addr; empty disables; supports unix:/path.sock")
	users := flag.String("users", "", "local neutral user map json for dynamic protocol users")
	panelURL := flag.String("panel-url", "", "Panel API base URL; empty disables panel sync")
	panelToken := flag.String("panel-token", "", "Panel API node token")
	panelNodeID := flag.String("panel-node-id", "", "Panel API node id")
	panelNodeType := flag.String("panel-node-type", defaultPanelNodeType, "Panel API node type")
	panelHY2NodeID := flag.String("panel-hy2-node-id", "", "Panel API HY2 node id for dual-node installs")
	panelHY2NodeType := flag.String("panel-hy2-node-type", "hysteria", "Panel API HY2 node type")
	panelEvery := flag.Duration("panel-every", time.Minute, "Panel API sync interval")
	topologyPath := flag.String("topology", "", "topology json path; enables multi-node mode with per-node outbounds")
	topologyCert := flag.String("cert", "", "topology mode: HY2 certificate path; default is cert.pem next to -config")
	topologyKey := flag.String("key", "", "topology mode: HY2 private key path; default is key.pem next to -config")
	nodeRateMbps := flag.Int("node-rate-mbps", 0, "shared node rate limit in Mbps; 0 disables")
	hy2UpMbps := flag.Int("hy2-up-mbps", 0, "Hysteria2 inbound advertised upload bandwidth in Mbps; 0 keeps config value")
	hy2DownMbps := flag.Int("hy2-down-mbps", 0, "Hysteria2 inbound advertised download bandwidth in Mbps; 0 keeps config value")
	hy2IgnoreClientBandwidth := flag.Bool("hy2-ignore-client-bandwidth", false, "force Hysteria2 server bandwidth settings instead of client-advertised bandwidth")
	hy2BrutalDebug := flag.Bool("hy2-brutal-debug", false, "enable Hysteria2 Brutal congestion debug logging")
	debugRuntimeLog := flag.String("debug-runtime-log", "", "optional CSV path for runtime/cgroup diagnostics")
	debugRuntimeEvery := flag.Duration("debug-runtime-every", time.Second, "runtime diagnostics sampling interval")
	scavengeEvery := flag.Duration("scavenge-every", 0, "periodically force GC and return free heap pages to the OS; trades CPU for lower RSS; 0 disables")
	memLimitMB := flag.Int("mem-limit-mb", 64, "Go runtime soft memory limit (GOMEMLIMIT) in MiB to cap heap/RSS growth; 0 disables")
	gcPercent := flag.Int("gc-percent", 50, "Go GC target percentage (GOGC); lower values reduce peak heap memory; 0 keeps Go default")
	flag.Parse()

	runtime.GOMAXPROCS(1)
	if *gcPercent > 0 && os.Getenv("GOGC") == "" {
		debug.SetGCPercent(*gcPercent)
	}
	if *memLimitMB > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(int64(*memLimitMB) << 20)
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

	caps := activeDriver.Capabilities()
	var topology panelapi.Topology
	var topologyNodes []panelapi.NodeSpec
	if *topologyPath != "" {
		loaded, err := panelapi.LoadTopology(*topologyPath)
		if err != nil {
			log.Fatal(err)
		}
		if err := core.ValidateTopologyCapabilities(loaded, caps); err != nil {
			log.Fatal(err)
		}
		topology = loaded
		topologyNodes = loaded.Nodes
		if *panelURL == "" || *panelToken == "" {
			log.Fatal("-topology requires -panel-url and -panel-token")
		}
		if err := core.GenerateTopologyConfig(ctx, activeDriver, *panelURL, *panelToken, topology, *config, *topologyCert, *topologyKey); err != nil {
			log.Fatal(err)
		}
		log.Printf("topology mode (%s): %d node(s), config generated at %s", activeDriver.Name(), len(topologyNodes), *config)
	}

	hy2TuningEnabled := *hy2UpMbps > 0 || *hy2DownMbps > 0 || *hy2IgnoreClientBandwidth || *hy2BrutalDebug
	tuning := core.HY2Tuning{
		Enabled:               hy2TuningEnabled,
		UpMbps:                *hy2UpMbps,
		DownMbps:              *hy2DownMbps,
		IgnoreClientBandwidth: *hy2IgnoreClientBandwidth,
		BrutalDebug:           *hy2BrutalDebug,
	}

	userManager := core.NewUserManagerWithOptions(*nodeRateMbps, caps.UserRateLimit)
	h := core.NewTrafficHook(userManager)
	engine, err := activeDriver.NewEngineFromFile(*config, tuning, h)
	if err != nil {
		log.Fatal(err)
	}

	if *api != "" {
		go func() {
			if err := serveStats(ctx, *api, h); err != nil && ctx.Err() == nil {
				log.Println(err)
			}
		}()
	}

	if err := engine.Start(); err != nil {
		log.Fatal(err)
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
	// Reclaim one-time config parsing, protobuf construction, and cert generation
	// heap allocations immediately after engine startup so baseline RSS stays low.
	debug.FreeOSMemory()

	var panel panelapi.Panel
	if *topologyPath != "" {
		panel = newTopologyPanel(*panelURL, *panelToken, topologyNodes, func(byNode map[string][]panelapi.User) error {
			return userManager.ApplyEngineByInbound(engine, groupNodeUsers(topologyNodes, byNode))
		})
	} else if *panelURL != "" {
		primary := panelapi.NewClient(*panelURL, *panelToken, *panelNodeID, *panelNodeType)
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
		syncer = &panelapi.Syncer{
			Panel:    panel,
			Snapshot: h.SnapshotDelta,
			Commit:   h.CommitSnapshot,
			Users:    newPanelUsersCallback(*topologyPath != "", userManager, h, engine),
			Every:    *panelEvery,
		}
		syncerDone = syncer.Start(ctx)
	}

	<-ctx.Done()
	if syncerDone != nil {
		<-syncerDone
	}
	if err := engine.Close(); err != nil {
		log.Println(err)
	}
	if syncer != nil {
		flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		syncer.FinalFlush(flushCtx)
		cancel()
	}
}
