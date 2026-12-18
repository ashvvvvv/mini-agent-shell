package hysteria

import (
	"context"
	"fmt"
	"log"

	"os"
	"os/exec"
	"sort"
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

type pendingKickEntry struct {
	gen      uint64
	isRotate bool // true when queued by credential rotation (must survive activeIDs across retries)
}

// Engine connects an official Hysteria 2 binary to mini-agent-shell with zero
// config reloads on user changes:
//   - Strict credential-only HTTP auth callback (`auth.type: http`)
//   - Persistent retryable kick queue (`POST /kick`) for deleted & rotated users
//   - Verified mandatory `trafficStats` API (`GET /traffic`) with baseline seeding
//   - Safe ACL-preserving SOCKS5 egress injection for managed JSON configs
type Engine struct {
	opts              core.AttachOptions
	inboundTag        string
	routeChains       bool
	defaultOutboundID int64
	hook              *core.TrafficHook
	tracker           *MetricsTracker

	mu          sync.Mutex
	statsAddr   string
	statsSecret string
	authSrv     *authServer
	pendingKick map[string]pendingKickEntry // id -> monotonic kick generation & kind (R-04 / H-01)
	kickGen     uint64
	reconciled  bool // true once initial GET /online reconciliation succeeds after startup (R-04)
	managedCmd  *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (*Engine, error) {
	tag := strings.TrimSpace(opts.InboundTag)
	if tag == "" {
		tag = defaultInboundTag
	}
	var routeChains bool
	var defaultOutboundID int64
	if opts.EgressProxy != nil && len(opts.EgressProxy.Routes) > 0 {
		routeChains = true
		defaultOutboundID = opts.EgressProxy.DefaultOutboundID
	}
	return &Engine{
		opts:              opts,
		inboundTag:        tag,
		routeChains:       routeChains,
		defaultOutboundID: defaultOutboundID,
		hook:              hook,
		tracker:           NewMetricsTracker(),
		pendingKick:       make(map[string]pendingKickEntry),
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
	var origCfgInfo os.FileInfo
	if cfgPath != "" {
		origCfgInfo, _ = os.Stat(cfgPath)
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

	managedExec := e.opts.HasStartCommand()
	canRewriteJSON := managedExec && meta.IsJSON && cfgPath != ""
	trustExternalAuth := strings.TrimSpace(os.Getenv("HYSTERIA_TRUST_EXTERNAL_AUTH")) == "1"

	if e.routeChains {
		if !canRewriteJSON {
			return fmt.Errorf("standalone hysteria per-user chain routing requires managed JSON config mode")
		}
		bin := strings.TrimSpace(e.opts.BinaryPath)
		if bin == "" {
			if strings.TrimSpace(e.opts.ExecStart) != "" && len(e.opts.ManagedArgs) == 0 {
				return fmt.Errorf("standalone hysteria per-user chain routing with -exec-start requires explicit -core-bin")
			}
			bin = "hysteria"
		}
		if err := checkHysteriaVersionFn(e.opts.StartContext(), bin, 2, 14); err != nil {
			return err
		}
	}

	// 2. Verify host config actually delegates auth to HTTP callback with a
	//    concrete fixed callback port unless we are rewriting a managed JSON
	//    config before launching hysteria (H-03 / M-03).
	if !canRewriteJSON {
		if cfgPath == "" {
			if !trustExternalAuth || strings.TrimSpace(e.opts.APIAddr) == "" {
				return fmt.Errorf("hysteria attach mode requires -config <path> to verify auth.type=http and auth.http.url against the running hysteria config (set HYSTERIA_TRUST_EXTERNAL_AUTH=1 alongside -core-api only if you have manually verified external auth configuration)")
			}
		} else {
			if meta.AuthType != "http" || meta.AuthURL == "" {
				return fmt.Errorf("hysteria config %q has auth.type=%q (url=%q); attach mode requires auth.type=http pointing to mini-agent-shell's auth callback so panel auth & revocation are actually enforced", cfgPath, meta.AuthType, meta.AuthURL)
			}
			if !isConcreteListenAddr(meta.AuthListen) {
				return fmt.Errorf("hysteria attach mode config %q has non-concrete auth.http.url listen address %q (port 0 is forbidden in attach mode because external hysteria needs a fixed callback port)", cfgPath, meta.AuthURL)
			}
		}
		if managedExec && !meta.IsJSON && (e.opts.EgressProxy != nil || e.opts.HY2Tuning.Enabled) {
			return fmt.Errorf("hysteria -exec-start with -node-rate-mbps/-upstream/-hy2-* auto-injection requires a JSON config (generate one via `xboard-generate-config --core hysteria`), got non-JSON config %q", cfgPath)
		}
	}

	// Verify egress proxy (address, credentials, AND ACL/default-outbound routing)
	// is genuinely wired into hysteria unless HYSTERIA_TRUST_EXTERNAL_AUTH=1 (M-03).
	if e.opts.EgressProxy != nil && !canRewriteJSON && !trustExternalAuth {
		if cfgPath == "" {
			return fmt.Errorf("hysteria attach mode with local socks5 egress requires -config <path> to verify matching socks5 outbound credentials and ACL routing (or set HYSTERIA_TRUST_EXTERNAL_AUTH=1)")
		}
		if ok, reason := meta.HasVerifiedSocks5Egress(cfgPath, e.opts.EgressProxy.Host, e.opts.EgressProxy.Port, e.opts.EgressProxy.Username, e.opts.EgressProxy.Password); !ok {
			return fmt.Errorf("hysteria attach mode cannot hot-inject local socks5 egress %s:%d into externally managed config %q (%s); configure an explicit matching socks5 outbound (including username/password) + ACL with fixed -egress-listen, launch a JSON config via -exec-start, or set HYSTERIA_TRUST_EXTERNAL_AUTH=1",
				e.opts.EgressProxy.Host, e.opts.EgressProxy.Port, cfgPath, reason)
		}
	}

	envAuthListen := strings.TrimSpace(os.Getenv("HYSTERIA_AUTH_LISTEN"))
	if !canRewriteJSON && envAuthListen != "" && meta.AuthListen != "" && !sameBindAddress(envAuthListen, meta.AuthListen) {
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
	authSrv, err := startAuthServerWithChains(authListen, authPath, e.hook, e.inboundTag, e.routeChains)
	if err != nil {
		return err
	}
	// In Attach Mode, ensure the actual bound listener address matches the
	// external hysteria config's auth.http.url host:port exactly (M-03).
	if !canRewriteJSON && meta.AuthListen != "" && !sameBindAddress(authSrv.Addr(), meta.AuthListen) {
		_ = authSrv.Close()
		return fmt.Errorf("hysteria auth callback bound to %q which does not match auth.http.url listen address %q in %q", authSrv.Addr(), meta.AuthListen, cfgPath)
	}
	e.authSrv = authSrv
	e.statsAddr = statsAddr
	e.statsSecret = statsSecret

	rewroteCfg := false
	cleanupOnErr := func() {
		_ = authSrv.Close()
		e.authSrv = nil
		if e.managedCmd != nil && e.managedCmd.Process != nil {
			_ = e.managedCmd.Process.Kill()
			_, _ = e.managedCmd.Process.Wait()
			e.managedCmd = nil
		}
		// M-04: Restore original managed JSON config file (preserving perms/UID/GID)
		// if process launch or trafficStats probe fails after rewriting it.
		if rewroteCfg && cfgPath != "" && len(rawCfg) > 0 {
			if rbErr := core.WriteFileWithMeta(cfgPath, ".mini-agent-shell-hy2-rb-*.json", rawCfg, origCfgInfo); rbErr != nil {
				log.Printf("hysteria config rollback warning (%q): %v", cfgPath, rbErr)
			}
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
			if err := core.WriteFileWithMeta(cfgPath, ".mini-agent-shell-hy2-*.json", updated, origCfgInfo); err != nil {
				cleanupOnErr()
				return fmt.Errorf("update hysteria json config %q: %w", cfgPath, err)
			}
			rewroteCfg = true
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
		ctx, cancel := context.WithTimeout(e.opts.StartContext(), 3*time.Second)
		initial, probeErr = fetchTraffic(ctx, e.statsAddr, e.statsSecret)
		cancel()
		if probeErr == nil {
			break
		}
		if strings.Contains(probeErr.Error(), " 401 ") || strings.Contains(probeErr.Error(), " 403 ") {
			break
		}
		if i+1 < attempts {
			select {
			case <-e.opts.StartContext().Done():
				cleanupOnErr()
				return e.opts.StartContext().Err()
			case <-time.After(200 * time.Millisecond):
			}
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
// speed updates are served live by the HTTP auth callback, removed users are
// queued in a generation-versioned pendingKick map retried until `POST /kick`
// succeeds, and on first sync after cold start/crash `GET /online` reconciles
// any active sessions whose panel accounts no longer exist (H-01 / R-04).
func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	return e.ApplyUsersByInboundContext(context.Background(), usersByInbound, oldByInbound)
}
func (e *Engine) ApplyUsersByInboundContext(ctx context.Context, usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	next := usersByInbound[e.inboundTag]
	old := oldByInbound[e.inboundTag]

	activeIDs := make([]string, 0, len(next))
	activeUsers := make(map[string]panelapi.User, len(next))
	for _, u := range next {
		if u.ID == 0 || (!e.routeChains && u.ID <= -2) {
			continue
		}
		idStr := userAuthID(u, e.routeChains)
		activeIDs = append(activeIDs, idStr)
		activeUsers[idStr] = u
	}

	seenDeleted := make(map[string]struct{})
	var deletedIDs []string
	addDeleted := func(id string) {
		if id == "" {
			return
		}
		if _, dup := seenDeleted[id]; !dup {
			seenDeleted[id] = struct{}{}
			deletedIDs = append(deletedIDs, id)
		}
	}

	seenRotated := make(map[string]struct{})
	var rotatedIDs []string
	var rotatedOldCreds []string

	if len(old) > 0 {
		removed, _ := core.UserChanges(old, next)
		for _, u := range removed {
			if u.ID == 0 || (!e.routeChains && u.ID <= -2) {
				continue
			}
			idStr := userAuthID(u, e.routeChains)
			if newUser, stillActive := activeUsers[idStr]; stillActive {
				// H-01: Credential rotation (same panel ID, changed UUID/password).
				// Ignore display-Name-only edits because Hysteria 2 authenticates
				// strictly by UUID/Password, avoiding unnecessary disconnects.
				if u.UUID == newUser.UUID && u.Password == newUser.Password {
					continue
				}
				if _, dup := seenRotated[idStr]; !dup {
					seenRotated[idStr] = struct{}{}
					rotatedIDs = append(rotatedIDs, idStr)
				}
				if u.UUID != "" && u.UUID != newUser.UUID && u.UUID != newUser.Password {
					rotatedOldCreds = append(rotatedOldCreds, u.UUID)
				}
				if u.Password != "" && u.Password != newUser.Password && u.Password != newUser.UUID {
					rotatedOldCreds = append(rotatedOldCreds, u.Password)
				}
			} else {
				addDeleted(idStr)
			}
		}
	}

	// R-04: On first sync after process start/restart, reconcile against live
	// Hysteria 2 `GET /online` sessions so users revoked before a crash (whose
	// in-memory pendingKick was lost) are still detected and kicked.
	e.mu.Lock()
	needReconcile := !e.reconciled && e.statsAddr != ""
	statsAddr := e.statsAddr
	statsSecret := e.statsSecret
	e.mu.Unlock()

	reconciledOK := false
	if needReconcile {
		recCtx, recCancel := context.WithTimeout(ctx, 5*time.Second)
		online, err := fetchOnline(recCtx, statsAddr, statsSecret)
		recCancel()
		if err != nil {
			log.Printf("hysteria /online reconciliation failed (will retry on next sync): %v", err)
		} else {
			reconciledOK = true
			for id, conns := range online {
				if conns > 0 {
					if _, active := activeUsers[id]; !active {
						addDeleted(id)
					}
				}
			}
		}
	}

	e.mu.Lock()
	authSrv := e.authSrv
	if reconciledOK {
		e.reconciled = true
	}
	for _, id := range deletedIDs {
		e.kickGen++
		e.pendingKick[id] = pendingKickEntry{gen: e.kickGen, isRotate: false}
	}
	for _, id := range activeIDs {
		// Clear stale deletion kicks if a deleted account was re-enabled, but
		// preserve credential-rotation kicks so they retry until POST /kick succeeds.
		if entry, exists := e.pendingKick[id]; exists && !entry.isRotate {
			delete(e.pendingKick, id)
		}
	}
	for _, id := range rotatedIDs {
		e.kickGen++
		e.pendingKick[id] = pendingKickEntry{gen: e.kickGen, isRotate: true}
	}
	e.mu.Unlock()

	// Block deleted IDs and rotated old credentials BEFORE POST /kick so
	// auto-reconnecting clients cannot slip back in during the kick round-trip,
	// while immediately allowing re-added accounts and rotated new credentials.
	if authSrv != nil {
		authSrv.setRevoked(deletedIDs, activeIDs, rotatedOldCreds)
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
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
	if !e.routeChains {
		e.tracker.Apply(current, e.hook, e.inboundTag)
		return nil
	}
	e.tracker.ApplyWithTag(current, e.hook, func(key string) (string, string) {
		if key == "__relay__" {
			return e.inboundTag, key
		}
		if base, suffix, ok := strings.Cut(key, "@"); ok && base != "" && suffix != "" {
			if suffix == "0" {
				return e.inboundTag, base
			}
			return e.inboundTag + "@" + suffix, base
		}
		return core.TrafficTag(e.inboundTag, e.defaultOutboundID), key
	})
	return nil
}

// flushPendingKicks retries POST /kick for all users still in pendingKick and
// deletes each ID ONLY after HTTP 2xx AND ONLY if its kick generation has not
// advanced while the request was in flight (H-01 / R-04).
func (e *Engine) flushPendingKicks(ctx context.Context) {
	e.mu.Lock()
	if len(e.pendingKick) == 0 || e.statsAddr == "" {
		e.mu.Unlock()
		return
	}
	sent := make(map[string]uint64, len(e.pendingKick))
	ids := make([]string, 0, len(e.pendingKick))
	for id, entry := range e.pendingKick {
		sent[id] = entry.gen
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
	for id, sentGen := range sent {
		if cur, ok := e.pendingKick[id]; ok && cur.gen == sentGen {
			delete(e.pendingKick, id)
		}
	}
	e.mu.Unlock()
}

func (e *Engine) ManagedPID() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.managedCmd != nil && e.managedCmd.Process != nil {
		return e.managedCmd.Process.Pid
	}
	return 0
}

func (e *Engine) launchExecStart() error {
	cmd := e.opts.StartCommand()
	if err := cmd.Start(); err != nil {
		return err
	}
	e.managedCmd = cmd
	log.Printf("started managed external hysteria via -exec-start (pid %d)", cmd.Process.Pid)
	return nil
}

func (e *Engine) processIdentity() (int, uint64) {
	pid := e.ManagedPID()
	if pid > 0 && len(e.opts.ManagedArgs) > 0 {
		return core.ProcessIdentity(pid)
	}
	binary := e.opts.BinaryPath
	if binary == "" {
		binary = "hysteria"
	}
	return core.ExternalProcessIdentity(pid, binary)
}
func (e *Engine) ExportTrackerBaseline() (panelapi.TrackerBaseline, bool) {
	if e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough {
		return panelapi.TrackerBaseline{}, false
	}
	return e.tracker.Baseline(e.processIdentity())
}
func (e *Engine) ImportTrackerBaseline(b panelapi.TrackerBaseline) {
	pid, start := e.processIdentity()
	e.tracker.Restore(b, pid, start)
}
