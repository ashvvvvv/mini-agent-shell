package hysteria

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
		UserRateLimit:    true,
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
//   - Real-time HTTP auth callback (`auth.type: http`) backed by live UserManager
//   - Instant kick (`POST /kick`) whenever a panel user is revoked
//   - Monotonic per-user stats (`GET /traffic`) with baseline seeding & restart safety
//   - Optional local SOCKS5 egress routing for node rate limiting & chained upstream
type Engine struct {
	opts       core.AttachOptions
	inboundTag string
	hook       *core.TrafficHook
	tracker    *MetricsTracker

	mu          sync.Mutex
	statsAddr   string
	statsSecret string
	authSrv     *authServer
	managedCmd  *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (*Engine, error) {
	tag := strings.TrimSpace(opts.InboundTag)
	if tag == "" {
		tag = defaultInboundTag
	}
	return &Engine{
		opts:       opts,
		inboundTag: tag,
		hook:       hook,
		tracker:    NewMetricsTracker(),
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

	// 1. Inspect optional -config (JSON or YAML; falls back to common paths in
	//    Attach Mode if present) to auto-detect auth.http.url & trafficStats.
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

	authListen := strings.TrimSpace(os.Getenv("HYSTERIA_AUTH_LISTEN"))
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

	// 2. Start pure-stdlib HTTP auth callback server before launching managed hysteria.
	authSrv, err := startAuthServer(authListen, authPath, e.hook)
	if err != nil {
		return err
	}
	e.authSrv = authSrv
	e.statsAddr = statsAddr
	e.statsSecret = statsSecret
	log.Printf("hysteria auth callback listening on %s (trafficStats=%s)", authSrv.URL(), statsAddr)

	// 3. When launching a managed JSON config via -exec-start, inject egress
	//    SOCKS5 outbound + ACL, HY2Tuning, and resolved auth callback URL.
	if strings.TrimSpace(e.opts.ExecStart) != "" {
		if meta.IsJSON && cfgPath != "" && (e.opts.EgressProxy != nil || e.opts.HY2Tuning.Enabled || meta.AuthURL != authSrv.URL()) {
			updated, err := injectEgressAndMetaIntoJSONConfig(rawCfg, authSrv.URL(), e.opts.EgressProxy, e.opts.HY2Tuning)
			if err != nil {
				_ = authSrv.Close()
				return err
			}
			if err := writeAtomicFile(cfgPath, updated); err != nil {
				_ = authSrv.Close()
				return fmt.Errorf("update hysteria json config %q: %w", cfgPath, err)
			}
		}
		if err := e.launchExecStart(); err != nil {
			_ = authSrv.Close()
			return fmt.Errorf("launch hysteria via -exec-start: %w", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, err := fetchTraffic(ctx, e.statsAddr, e.statsSecret)
			cancel()
			if err == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	// 4. Seed baseline traffic counters so historical bytes accumulated before
	//    attach are not double-billed.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if initial, err := fetchTraffic(ctx, e.statsAddr, e.statsSecret); err == nil {
		e.tracker.Seed(initial)
	}
	cancel()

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
	// In Attach Mode (managedCmd == nil), leave host systemd hysteria-server running!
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
// are disconnected immediately via Hysteria 2's native `POST /kick` API.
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
	statsAddr := e.statsAddr
	statsSecret := e.statsSecret
	e.mu.Unlock()

	// Mark removed users revoked BEFORE POST /kick so auto-reconnecting clients
	// cannot slip back in during the kick round-trip, and un-revoke re-added users.
	if authSrv != nil {
		authSrv.setRevoked(removedIDs, activeIDs)
	}
	if len(removedIDs) == 0 {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := kickUsers(ctx, statsAddr, statsSecret, removedIDs); err != nil {
		log.Printf("hysteria kick removed users %v warning: %v", removedIDs, err)
	}
	return nil
}

// PollStats pulls per-user cumulative counters via Hysteria 2's `GET /traffic`
// API and feeds monotonic deltas into TrafficHook.
func (e *Engine) PollStats(ctx context.Context) error {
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
