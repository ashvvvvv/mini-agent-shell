package hysteria

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func init() {
	core.RegisterDriver(NewDriver(), "hysteria2", "hy2")
}

// Driver implements core.Driver for attaching to an official standalone
// `hysteria` (Hysteria 2) server binary via its native `auth.type: http`
// callback and `trafficStats` HTTP API (`GET /traffic` + `POST /kick`).
type Driver struct{}

var _ core.Driver = Driver{}

func NewDriver() Driver {
	return Driver{}
}

func (Driver) Name() string {
	return "hysteria"
}

func (Driver) DefaultNodeType() string {
	return "hysteria"
}

func (Driver) DefaultInboundTag() string {
	return defaultInboundTag
}

func (Driver) Capabilities() core.BuildCapabilities {
	return core.BuildCapabilities{
		BuildID:          "sidecar-hysteria",
		CoreType:         "hysteria",
		Mode:             "sidecar",
		Hysteria2Inbound: true,
		DirectOutbound:   true,
		// Standalone Hysteria 2 enforces bandwidth at node/client-CC level rather
		// than per-UUID SOCKS5 egress passthrough (use -core singbox for per-UUID HY2 limits).
		UserRateLimit: false,
	}
}

func (Driver) MarshalConfig(ir core.ConfigIR) ([]byte, error) {
	return MarshalConfigIR(ir)
}

func (Driver) NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (core.Engine, error) {
	return NewEngine(opts, hook)
}

// Engine connects an official Hysteria 2 binary to mini-agent-shell with zero
// config reloads on user changes:
//   - Strict credential-only HTTP auth callback (`auth.type: http`)
//   - Persistent retryable kick queue (`POST /kick`) for revoked users
//   - Verified mandatory `trafficStats` API (`GET /traffic`) with baseline seeding
//   - Safe ACL-preserving SOCKS5 egress injection for managed JSON configs
type Engine struct {
	opts       core.AttachOptions
	inboundTag string
	hook       *core.TrafficHook
	tracker    *MetricsTracker

	mu          sync.Mutex
	statsAddr   string
	statsSecret string
	authSrv     *authServer
	pendingKick map[string]struct{}
	managedCmd  *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (*Engine, error) {
	tag := strings.TrimSpace(opts.InboundTag)
	if tag == "" {
		tag = defaultInboundTag
	}
	return &Engine{
		opts:        opts,
		inboundTag:  tag,
		hook:        hook,
		tracker:     NewMetricsTracker(),
		pendingKick: make(map[string]struct{}),
	}, nil
}

// AuthURL returns the active HTTP auth callback URL once Start() succeeds.
func (e *Engine) AuthURL() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.authSrv == nil {
		return ""
	}
	return e.authSrv.URL()
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Reject unsupported per-UUID egress passthrough early instead of silently ignoring it (M-03).
	if e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough {
		return fmt.Errorf("standalone hysteria adapter does not support -egress-user-passthrough (use -core singbox for per-UUID Hysteria 2 egress passthrough, or omit -egress-user-passthrough for native Hysteria 2 auth/stats/kick)")
	}

	// 1. Inspect -config (JSON or YAML; falls back to common paths in Attach Mode).
	cfgPath := strings.TrimSpace(e.opts.ConfigPath)
	if cfgPath == "" {
		for _, candidate := range []string{"/etc/hysteria/config.yaml", "/etc/hysteria/config.json"} {
			if _, err := os.Stat(candidate); err == nil {
				cfgPath = candidate
				break
			}
		}
	}

	var meta hysteriaConfigMeta
	var rawCfg []byte
	if cfgPath != "" {
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			return fmt.Errorf("read hysteria config %q: %w", cfgPath, err)
		}
		parsed, err := parseHysteriaConfig(data)
		if err != nil {
			return err
		}
		meta = parsed
		rawCfg = data
	}

	managedExec := strings.TrimSpace(e.opts.ExecStart) != ""
	canRewriteJSON := managedExec && meta.IsJSON && cfgPath != ""

	// 2. Verify host config actually delegates auth to HTTP callback unless we
	//    are about to rewrite a managed JSON config before launching hysteria (H-03).
	if !canRewriteJSON {
		if cfgPath == "" {
			if strings.TrimSpace(e.opts.APIAddr) == "" {
				return fmt.Errorf("hysteria attach mode requires -config <path> (or explicit -core-api with HYSTERIA_AUTH_LISTEN/HYSTERIA_API_SECRET)")
			}
		} else {
			if meta.AuthType != "http" || meta.AuthURL == "" {
				return fmt.Errorf("hysteria config %q has auth.type=%q (url=%q); attach mode requires auth.type=http pointing to mini-agent-shell's auth callback so panel auth & revocation are actually enforced", cfgPath, meta.AuthType, meta.AuthURL)
			}
		}
		if managedExec && !meta.IsJSON && (e.opts.EgressProxy != nil || e.opts.HY2Tuning.Enabled) {
			return fmt.Errorf("hysteria -exec-start with -node-rate-mbps/-upstream/-hy2-* auto-injection requires a JSON config (generate one via `xboard-generate-config --core hysteria`), got non-JSON config %q", cfgPath)
		}
	}

	// Verify egress proxy is actually wired into hysteria instead of silently ignoring it (M-04).
	if e.opts.EgressProxy != nil && !canRewriteJSON {
		if !meta.HasSocks5Addr(e.opts.EgressProxy.Host, e.opts.EgressProxy.Port) {
			return fmt.Errorf("hysteria attach mode cannot hot-inject local socks5 egress %s:%d into externally managed config %q; either configure an explicit matching socks5 outbound + ACL with fixed -egress-listen, or launch a JSON config via -exec-start",
				e.opts.EgressProxy.Host, e.opts.EgressProxy.Port, cfgPath)
		}
	}

	envAuthListen := strings.TrimSpace(os.Getenv("HYSTERIA_AUTH_LISTEN"))
	if !canRewriteJSON && envAuthListen != "" && meta.AuthListen != "" && !strings.HasSuffix(meta.AuthListen, ":0") && normalizeDialAddr(envAuthListen) != normalizeDialAddr(meta.AuthListen) {
		return fmt.Errorf("HYSTERIA_AUTH_LISTEN (%q) does not match auth.http.url listen address (%q) in %q", envAuthListen, meta.AuthListen, cfgPath)
	}

	authListen := envAuthListen
	if authListen == "" {
		authListen = meta.AuthListen
	}
	if authListen == "" {
		authListen = defaultAuthListen
	}
	authPath := meta.AuthPath
	if authPath == "" {
		authPath = defaultAuthPath
	}

	statsAddr := strings.TrimSpace(e.opts.APIAddr)
	if statsAddr == "" {
		statsAddr = meta.StatsListen
	}
	if statsAddr == "" {
		statsAddr = defaultStatsListen
	}
	statsSecret := strings.TrimSpace(os.Getenv("HYSTERIA_API_SECRET"))
	if statsSecret == "" {
		statsSecret = meta.StatsSecret
	}

	// 3. Start pure-stdlib HTTP auth callback server before launching managed hysteria.
	authSrv, err := startAuthServer(authListen, authPath, e.hook)
	if err != nil {
		return err
	}
	e.authSrv = authSrv
	e.statsAddr = statsAddr
	e.statsSecret = statsSecret

	cleanupOnErr := func() {
		_ = authSrv.Close()
		e.authSrv = nil
		if e.managedCmd != nil && e.managedCmd.Process != nil {
			_ = e.managedCmd.Process.Kill()
			_, _ = e.managedCmd.Process.Wait()
			e.managedCmd = nil
		}
	}

	// 4. When launching a managed JSON config via -exec-start, safely merge
	//    egress SOCKS5 outbound + ACL (preserving reject rules), HY2Tuning, and auth URL.
	if managedExec {
		if canRewriteJSON && (e.opts.EgressProxy != nil || e.opts.HY2Tuning.Enabled || meta.AuthURL != authSrv.URL()) {
			updated, err := injectEgressAndMetaIntoJSONConfig(rawCfg, authSrv.URL(), e.opts.EgressProxy, e.opts.HY2Tuning)
			if err != nil {
				cleanupOnErr()
				return err
			}
			if err := writeAtomicFile(cfgPath, updated); err != nil {
				cleanupOnErr()
				return fmt.Errorf("update hysteria json config %q: %w", cfgPath, err)
			}
		}
		if err := e.launchExecStart(); err != nil {
			cleanupOnErr()
			return fmt.Errorf("launch hysteria via -exec-start: %w", err)
		}
	}

	// 5. Mandatory verification & baseline seeding of Hysteria 2 trafficStats API (H-05).
	//    Never claim attach succeeded if billing/kick API is unreachable or unauthorized.
	var initial map[string][2]int64
	var probeErr error
	attempts := 1
	if managedExec {
		attempts = 25 // up to ~5s startup grace for newly launched managed process
	}
	for i := 0; i < attempts; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		initial, probeErr = fetchTraffic(ctx, e.statsAddr, e.statsSecret)
		cancel()
		if probeErr == nil {
			break
		}
		if i+1 < attempts {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if probeErr != nil {
		cleanupOnErr()
		return fmt.Errorf("hysteria trafficStats API at %s failed health/auth check (verify trafficStats.listen and trafficStats.secret): %w", e.statsAddr, probeErr)
	}
	e.tracker.Seed(initial)
	log.Printf("hysteria attached: auth callback=%s trafficStats=%s", authSrv.URL(), statsAddr)
	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	authSrv := e.authSrv
	e.authSrv = nil
	cmd := e.managedCmd
	e.managedCmd = nil
	e.mu.Unlock()

	if authSrv != nil {
		_ = authSrv.Close()
	}
	// In Attach Mode (managedCmd == nil), leave host systemd hysteria-server running.
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	return nil
}

func (e *Engine) InboundTags() []string {
	return []string{e.inboundTag}
}

// ApplyUsersByInbound never restarts or rewrites hysteria config: new users and
// speed updates are served live by the HTTP auth callback, and removed users
// are added to a persistent pendingKick set retried until `POST /kick` succeeds (H-01).
func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	next := usersByInbound[e.inboundTag]
	old := oldByInbound[e.inboundTag]

	activeIDs := make([]string, 0, len(next))
	for _, u := range next {
		if u.ID > 0 {
			activeIDs = append(activeIDs, strconv.Itoa(u.ID))
		}
	}

	var removedIDs []string
	if len(old) > 0 {
		removed, _ := core.UserChanges(old, next)
		seen := make(map[string]struct{}, len(removed))
		for _, u := range removed {
			if u.ID > 0 {
				idStr := strconv.Itoa(u.ID)
				if _, ok := seen[idStr]; !ok {
					seen[idStr] = struct{}{}
					removedIDs = append(removedIDs, idStr)
				}
			}
		}
	}

	e.mu.Lock()
	authSrv := e.authSrv
	for _, id := range removedIDs {
		e.pendingKick[id] = struct{}{}
	}
	for _, id := range activeIDs {
		delete(e.pendingKick, id)
	}
	e.mu.Unlock()

	// Mark removed users revoked BEFORE POST /kick so auto-reconnecting clients
	// cannot slip back in during the kick round-trip, and un-revoke re-added users.
	if authSrv != nil {
		authSrv.setRevoked(removedIDs, activeIDs)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.flushPendingKicks(ctx)
	return nil
}

// PollStats pulls per-user cumulative counters via Hysteria 2's `GET /traffic`
// API, feeds monotonic deltas into TrafficHook, and retries any pending kicks.
func (e *Engine) PollStats(ctx context.Context) error {
	e.flushPendingKicks(ctx)

	e.mu.Lock()
	statsAddr := e.statsAddr
	statsSecret := e.statsSecret
	e.mu.Unlock()
	if statsAddr == "" {
		return nil
	}
	current, err := fetchTraffic(ctx, statsAddr, statsSecret)
	if err != nil {
		return err
	}
	e.tracker.Apply(current, e.hook, e.inboundTag)
	return nil
}

// flushPendingKicks retries POST /kick for all users still in pendingKick and
// removes IDs ONLY after the management API returns HTTP 2xx (H-01).
func (e *Engine) flushPendingKicks(ctx context.Context) {
	e.mu.Lock()
	if len(e.pendingKick) == 0 || e.statsAddr == "" {
		e.mu.Unlock()
		return
	}
	ids := make([]string, 0, len(e.pendingKick))
	for id := range e.pendingKick {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	statsAddr := e.statsAddr
	statsSecret := e.statsSecret
	e.mu.Unlock()

	if err := kickUsers(ctx, statsAddr, statsSecret, ids); err != nil {
		log.Printf("hysteria kick pending users %v failed (will retry on next cycle): %v", ids, err)
		return
	}

	e.mu.Lock()
	for _, id := range ids {
		delete(e.pendingKick, id)
	}
	e.mu.Unlock()
}

func (e *Engine) launchExecStart() error {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/C", e.opts.ExecStart)
	} else {
		cmd = exec.Command("sh", "-c", e.opts.ExecStart)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	e.managedCmd = cmd
	log.Printf("started managed external hysteria via -exec-start (pid %d)", cmd.Process.Pid)
	return nil
}

func writeAtomicFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mini-agent-shell-hy2-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
