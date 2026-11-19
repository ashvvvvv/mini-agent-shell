package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func init() {
	core.RegisterDriver(NewDriver(), "sing-box", "sb")
}

// Driver implements core.Driver for attaching to an already-installed official
// `sing-box` binary on the host (supporting VLESS+REALITY, Hysteria2, VMess,
// Trojan, Shadowsocks, TUIC, AnyTLS, dual-node & multi-node topologies).
type Driver struct {
	runner Runner
}

var _ core.Driver = Driver{}

func NewDriver() Driver {
	return Driver{runner: execRunner{}}
}

func (Driver) Name() string {
	return "singbox"
}

func (Driver) DefaultNodeType() string {
	return "vless"
}

func (Driver) DefaultInboundTag() string {
	return defaultInboundTag
}

func (Driver) Capabilities() core.BuildCapabilities {
	return core.BuildCapabilities{
		BuildID:             "sidecar-singbox",
		CoreType:            "singbox",
		Mode:                "sidecar",
		VLESSInbound:        true,
		Hysteria2Inbound:    true,
		AnyTLSInbound:       true,
		ShadowsocksOutbound: true,
		DirectOutbound:      true,
		UserRateLimit:       true,
	}
}

func (Driver) MarshalConfig(ir core.ConfigIR) ([]byte, error) {
	return MarshalConfigIR(ir)
}

func (d Driver) NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (core.Engine, error) {
	r := d.runner
	if r == nil {
		r = execRunner{}
	}
	return NewEngineWithRunner(opts, hook, r)
}

// Engine attaches to an official host `sing-box` binary via validated atomic
// config updates (`sing-box check -c <tmp>` -> atomic rename -> SIGHUP /
// systemctl reload), supporting both native zero-patch per-user `auth_user`
// SOCKS5 egress passthrough and passive Clash API `/connections` stats polling.
type Engine struct {
	opts        core.AttachOptions
	bin         string
	configPath  string
	clashAddr   string
	clashSecret string
	hook        *core.TrafficHook
	runner      Runner
	tracker     *ConnectionTracker

	mu            sync.Mutex
	baseConfig    map[string]any
	lastRendered  map[string]any
	inbounds      map[string]inboundMeta
	inboundOrder  []string
	synced        bool
	egressWritten bool
	managedCmd    *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngineWithRunner(opts core.AttachOptions, hook *core.TrafficHook, runner Runner) (*Engine, error) {
	if runner == nil {
		runner = execRunner{}
	}
	bin := strings.TrimSpace(opts.BinaryPath)
	if bin == "" {
		bin = "sing-box"
	}
	cfgPath := strings.TrimSpace(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = defaultConfigPath
	}
	return &Engine{
		opts:       opts,
		bin:        bin,
		configPath: cfgPath,
		clashAddr:  strings.TrimSpace(opts.APIAddr),
		hook:       hook,
		runner:     runner,
		tracker:    NewConnectionTracker(),
		inbounds:   make(map[string]inboundMeta),
	}, nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	raw, err := os.ReadFile(e.configPath)
	if err != nil {
		return fmt.Errorf("read sing-box config %q (pass -config /path/to/config.json): %w", e.configPath, err)
	}
	baseCfg, meta, err := parseSingboxConfig(raw)
	if err != nil {
		return err
	}
	// Strip any leftover mini-agent-shell-* egress entries from a prior crash.
	stripManagedEgress(baseCfg)
	applyHY2Tuning(baseCfg, e.opts.HY2Tuning)

	byTag := make(map[string]inboundMeta, len(meta.Inbounds))
	order := make([]string, 0, len(meta.Inbounds))
	for _, in := range meta.Inbounds {
		byTag[in.Tag] = in
		order = append(order, in.Tag)
	}
	if targetTag := strings.TrimSpace(e.opts.InboundTag); targetTag != "" {
		if m, ok := byTag[targetTag]; ok {
			byTag = map[string]inboundMeta{targetTag: m}
			order = []string{targetTag}
		}
	}
	if len(order) == 0 {
		return fmt.Errorf("no manageable proxy inbounds found in sing-box config %q", e.configPath)
	}

	e.baseConfig = baseCfg
	e.inbounds = byTag
	e.inboundOrder = order

	if e.clashAddr == "" && meta.ClashAPI != "" {
		e.clashAddr = meta.ClashAPI
	}
	e.clashSecret = meta.ClashSecret

	// Optionally launch sing-box if managed via -exec-start.
	if strings.TrimSpace(e.opts.ExecStart) != "" {
		if err := e.launchExecStart(); err != nil {
			return fmt.Errorf("launch sing-box via -exec-start: %w", err)
		}
	}

	// Seed Clash API baseline if passive stats polling is active.
	if !e.egressAccountsTraffic() {
		if e.clashAddr != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if rawConns, err := fetchClashConnections(ctx, e.clashAddr, e.clashSecret); err == nil {
				if conns, err := ParseClashConnectionsJSON(rawConns); err == nil {
					e.tracker.Seed(conns)
				}
			}
			cancel()
		} else {
			log.Printf("sing-box: neither -egress-user-passthrough nor experimental.clash_api is configured; enable -egress-user-passthrough for zero-loss per-UUID accounting, rate limiting, and instant kick")
		}
	}

	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	cmd := e.managedCmd
	e.managedCmd = nil
	needDetach := e.egressWritten && cmd == nil && e.lastRendered != nil
	snapshot := e.lastRendered
	e.mu.Unlock()

	// Cleanly detach our dynamic mini-agent-shell-* SOCKS5 outbounds & route rules
	// when leaving an externally-managed host systemd sing-box running.
	if needDetach {
		if cleanCfg, err := cloneConfigMap(snapshot); err == nil {
			stripManagedEgress(cleanCfg)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := e.writeCheckAndReload(ctx, cleanCfg, nil); err != nil {
				log.Printf("sing-box detach cleanup warning: %v", err)
			}
			cancel()
		}
	}

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	return nil
}

func (e *Engine) InboundTags() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.inboundOrder))
	copy(out, e.inboundOrder)
	return out
}

func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.baseConfig == nil {
		return fmt.Errorf("sing-box adapter not started")
	}

	// Skip config rewrite, validation, and SIGHUP completely when no user
	// credentials changed (e.g. speed-limit-only panel updates).
	if e.synced {
		changed := false
		for _, tag := range e.inboundOrder {
			old := oldByInbound[tag]
			if old == nil {
				old = map[int]panelapi.User{}
			}
			removed, added := core.UserChanges(old, usersByInbound[tag])
			if len(removed) > 0 || len(added) > 0 {
				changed = true
				break
			}
		}
		if !changed {
			return nil
		}
	}

	cfg, err := cloneConfigMap(e.baseConfig)
	if err != nil {
		return fmt.Errorf("clone base sing-box config: %w", err)
	}

	rawInbounds, _ := cfg["inbounds"].([]any)
	var perUserTargets []egressUserTarget

	for _, tag := range e.inboundOrder {
		meta := e.inbounds[tag]
		users := usersByInbound[tag]
		renderedUsers, err := buildInboundUsers(meta, users, func(u panelapi.User) string {
			return e.userEmailLocked(tag, u)
		})
		if err != nil {
			return err
		}
		if meta.Index >= 0 && meta.Index < len(rawInbounds) {
			if m, ok := rawInbounds[meta.Index].(map[string]any); ok {
				m["users"] = renderedUsers
			}
		}
		if e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough {
			for _, u := range users {
				if em := e.userEmailLocked(tag, u); em != "" {
					perUserTargets = append(perUserTargets, egressUserTarget{
						InboundTag: tag,
						Email:      em,
					})
				}
			}
		}
	}

	if e.opts.EgressProxy != nil {
		injectEgressIntoConfig(cfg, e.opts.EgressProxy, e.inboundOrder, perUserTargets)
	}

	if err := e.writeCheckAndReload(context.Background(), cfg, e.managedCmd); err != nil {
		return err
	}

	e.lastRendered = cfg
	e.synced = true
	e.egressWritten = e.opts.EgressProxy != nil
	return nil
}

// PollStats polls sing-box's Clash API `/connections` when running in passive
// mode (without -egress-user-passthrough). In UserPassthrough mode this is a
// no-op because egress/socks5 directly counts 100% of TCP+UDP bytes with zero
// SIGHUP loss.
func (e *Engine) PollStats(ctx context.Context) error {
	if e.egressAccountsTraffic() || e.clashAddr == "" {
		return nil
	}
	raw, err := fetchClashConnections(ctx, e.clashAddr, e.clashSecret)
	if err != nil {
		return err
	}
	conns, err := ParseClashConnectionsJSON(raw)
	if err != nil {
		return err
	}
	defaultTag := defaultInboundTag
	e.mu.Lock()
	if len(e.inboundOrder) > 0 {
		defaultTag = e.inboundOrder[0]
	}
	e.mu.Unlock()
	e.tracker.Apply(conns, e.hook, defaultTag)
	return nil
}

func (e *Engine) egressAccountsTraffic() bool {
	return e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough
}

func (e *Engine) userEmailLocked(tag string, u panelapi.User) string {
	key := resolveSingboxUserKey(u)
	if key == "" {
		return ""
	}
	if len(e.inboundOrder) > 1 {
		return tag + "|" + key
	}
	return key
}

// writeCheckAndReload marshals cfg to a sibling temp file, validates it with
// `sing-box check -c <tmp>` BEFORE atomically replacing e.configPath, and then
// triggers reload. If validation fails, the live config on disk is untouched.
func (e *Engine) writeCheckAndReload(ctx context.Context, cfg map[string]any, managed *exec.Cmd) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sing-box config: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(e.configPath)
	tmp, err := os.CreateTemp(dir, ".mini-agent-shell-singbox-*.json")
	if err != nil {
		return fmt.Errorf("create temp sing-box config in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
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

	if err := e.runner.CheckConfig(ctx, e.bin, tmpPath); err != nil {
		return fmt.Errorf("validate sing-box config (%s check): %w", e.bin, err)
	}

	if err := os.Rename(tmpPath, e.configPath); err != nil {
		return fmt.Errorf("replace sing-box config %q: %w", e.configPath, err)
	}
	cleanupTmp = false

	if managed != nil && managed.Process != nil {
		if runtime.GOOS != "windows" {
			if err := managed.Process.Signal(syscall.SIGHUP); err == nil {
				return nil
			}
		}
		// Fallback on Windows or if SIGHUP failed: restart managed child cleanly.
		_ = managed.Process.Kill()
		_, _ = managed.Process.Wait()
		return e.launchExecStart()
	}

	return e.runner.ReloadExternal(ctx, e.bin)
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
	log.Printf("started managed external sing-box via -exec-start (pid %d)", cmd.Process.Pid)
	return nil
}
