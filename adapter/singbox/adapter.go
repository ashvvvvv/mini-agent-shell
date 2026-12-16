package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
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
// `sing-box` binary on the host (supporting VLESS+REALITY, Hysteria2, AnyTLS,
// VMess, Trojan, Shadowsocks, TUIC, dual-node & multi-node topologies).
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

// Engine attaches to an official host `sing-box` binary via transactional
// validated config updates (`sing-box check -c <tmp>` -> atomic rename ->
// instance-scoped reload, with automatic rollback to the previous config if
// reload fails). Per-UUID traffic accounting, rate limiting, and instant kick
// are handled directly in mini-agent-shell's local SOCKS5 egress hub via
// sing-box's native `auth_user` routing rules (zero bytes lost across SIGHUP).
type Engine struct {
	opts       core.AttachOptions
	bin        string
	configPath string
	hook       *core.TrafficHook
	runner     Runner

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
		hook:       hook,
		runner:     runner,
		inbounds:   make(map[string]inboundMeta),
	}, nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Official sing-box binaries do not ship with_v2ray_api and their Clash API
	// /connections metadata omits user identity (H-06 / M-05). Require verified
	// per-UUID SOCKS5 egress passthrough unless SINGBOX_ALLOW_UNACCOUNTED=1 is set.
	if !e.egressAccountsTraffic() && strings.TrimSpace(os.Getenv("SINGBOX_ALLOW_UNACCOUNTED")) != "1" {
		return fmt.Errorf("sing-box requires -egress-user-passthrough for reliable per-UUID traffic accounting (official sing-box Clash API /connections lacks user identity and SIGHUP wipes in-memory counters; set SINGBOX_ALLOW_UNACCOUNTED=1 only if you explicitly want user sync without traffic accounting)")
	}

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
	relays := make(map[string]bool, len(e.opts.LocalRelays))
	for _, relay := range e.opts.LocalRelays {
		relays[relay.Tag] = true
	}
	for _, in := range meta.Inbounds {
		if relays[in.Tag] {
			continue
		}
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
	for _, tag := range order {
		in := byTag[tag]
		if in.Type == "vless" {
			if ov, ok := e.opts.InboundFlows[tag]; ok && ov.Set {
				in.Flow = strings.TrimSpace(ov.Flow)
			} else if len(order) == 1 && e.opts.DefaultVLESSFlow.Set {
				in.Flow = strings.TrimSpace(e.opts.DefaultVLESSFlow.Flow)
			}
			if in.FramedTransport && strings.EqualFold(in.Flow, "xtls-rprx-vision") {
				in.Flow = ""
			}
			byTag[tag] = in
		}
	}
	// R-01: Fail fast on startup if an existing forwarding rule ahead of reject
	// rules would allow managed-inbound traffic to bypass egress accounting.
	if e.opts.EgressProxy != nil {
		if err := validateConfigForEgressAccounting(baseCfg, order); err != nil {
			return err
		}
	}

	e.baseConfig = baseCfg
	e.inbounds = byTag
	e.inboundOrder = order

	// A V2 candidate starts once with the complete user and egress configuration.
	if e.opts.StartupContext == nil && e.opts.HasStartCommand() {
		if err := e.launchExecStart(); err != nil {
			return fmt.Errorf("launch sing-box via -exec-start: %w", err)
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
	return e.ApplyUsersByInboundContext(context.Background(), usersByInbound, oldByInbound)
}
func (e *Engine) ApplyUsersByInboundContext(ctx context.Context, usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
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
		if err := injectEgressIntoConfig(cfg, e.opts.EgressProxy, e.inboundOrder, perUserTargets); err != nil {
			return err
		}
	}

	if err := e.writeCheckAndReload(ctx, cfg, e.managedCmd); err != nil {
		return err
	}

	e.lastRendered = cfg
	e.synced = true
	e.egressWritten = e.opts.EgressProxy != nil
	return nil
}

// PollStats is a no-op for sing-box because per-UUID TCP+UDP traffic is
// accounted directly in mini-agent-shell's local SOCKS5 egress hub with zero
// loss across SIGHUP reloads.
func (e *Engine) PollStats(_ context.Context) error {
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

// writeCheckAndReload performs a transactional config update (M-01):
//  1. Snapshots the previous live config file bytes.
//  2. Writes new JSON to a sibling temp file and validates via `sing-box check`.
//  3. Atomically renames into place and reloads the target sing-box instance.
//  4. If reload fails, atomically rolls back the previous config file so disk
//     state never diverges from the running process.
func (e *Engine) writeCheckAndReload(ctx context.Context, cfg map[string]any, managed *exec.Cmd) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sing-box config: %w", err)
	}
	data = append(data, '\n')

	prevInfo, _ := os.Stat(e.configPath)
	prevData, prevReadErr := os.ReadFile(e.configPath)

	tmpPath, err := core.WriteTempFilePreservingMeta(e.configPath, ".mini-agent-shell-singbox-*.json", data)
	if err != nil {
		return fmt.Errorf("create temp sing-box config: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := e.runner.CheckConfig(ctx, e.bin, tmpPath); err != nil {
		return fmt.Errorf("validate sing-box config (%s check): %w", e.bin, err)
	}

	if err := os.Rename(tmpPath, e.configPath); err != nil {
		return fmt.Errorf("replace sing-box config %q: %w", e.configPath, err)
	}
	cleanupTmp = false

	reloadErr := e.triggerReload(ctx, managed)
	if reloadErr != nil {
		if prevReadErr == nil {
			if rbErr := core.WriteFileWithMeta(e.configPath, ".mini-agent-shell-singbox-rb-*.json", prevData, prevInfo); rbErr != nil {
				return fmt.Errorf("reload sing-box failed (%v) and config rollback also failed (%v)", reloadErr, rbErr)
			}
			return fmt.Errorf("reload sing-box failed (previous config restored): %w", reloadErr)
		}
		return reloadErr
	}
	return nil
}

func (e *Engine) triggerReload(ctx context.Context, managed *exec.Cmd) error {
	if managed == nil && e.opts.StartupContext != nil && e.opts.HasStartCommand() {
		return e.launchExecStart()
	}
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
	return e.runner.ReloadExternal(ctx, e.bin, e.configPath)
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
	log.Printf("started managed external sing-box via -exec-start (pid %d)", cmd.Process.Pid)
	return nil
}
