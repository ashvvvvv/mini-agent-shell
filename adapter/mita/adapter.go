package mita

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func init() {
	core.RegisterDriver(NewDriver(), "mieru")
}

// Driver implements core.Driver for attaching to an already-installed official
// `mita` (Mieru server) binary on the host.
type Driver struct {
	runner Runner
}

var _ core.Driver = Driver{}

func NewDriver() Driver {
	return Driver{runner: execRunner{}}
}

func (Driver) Name() string {
	return "mita"
}

func (Driver) DefaultNodeType() string {
	return "mieru"
}

func (Driver) DefaultInboundTag() string {
	return "mieru-in"
}

func (Driver) Capabilities() core.BuildCapabilities {
	return core.BuildCapabilities{
		BuildID:        "sidecar-mita",
		CoreType:       "mita",
		Mode:           "sidecar",
		MieruInbound:   true,
		DirectOutbound: true,
		UserRateLimit:  true,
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

// Engine attaches to an official host `mita` daemon via its CLI control plane
// (`mita status`, `mita describe config`, `mita replace config`, `mita reload`,
// `mita get metrics`) and optionally routes egress through the shell's local
// SOCKS5 rate-limiting proxy.
type Engine struct {
	opts          core.AttachOptions
	bin           string
	inboundTag    string
	hook          *core.TrafficHook
	runner        Runner
	tracker       *MetricsTracker
	procIDFn      func() (int, uint64)
	markerWriteFn func(string, []byte, os.FileMode) error

	mu             sync.Mutex
	baseConfig     map[string]any
	synced         bool
	baselineSeeded bool
	proxyRunning   bool
	needRestart    bool
	managedCmd     *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngineWithRunner(opts core.AttachOptions, hook *core.TrafficHook, runner Runner) (*Engine, error) {
	if runner == nil {
		runner = execRunner{}
	}
	bin := strings.TrimSpace(opts.BinaryPath)
	if bin == "" {
		bin = "mita"
	}
	tag := strings.TrimSpace(opts.InboundTag)
	if tag == "" {
		tag = "mieru-in"
	}
	return &Engine{
		opts:       opts,
		bin:        bin,
		inboundTag: tag,
		hook:       hook,
		runner:     runner,
		tracker:    NewMetricsTracker(),
	}, nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	ctx := e.opts.StartContext()

	// 1. Verify host mita daemon is reachable; optionally run ExecStart if configured.
	statusOut, statusErr := e.checkStatus(ctx)
	if statusErr != nil && e.opts.HasStartCommand() {
		if err := e.launchExecStart(); err != nil {
			return fmt.Errorf("launch mita via -exec-start: %w", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			statusOut, statusErr = e.checkStatus(ctx)
			if statusErr == nil {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
	} else if statusErr != nil && e.opts.StopOnClose {
		// In V2 Managed Mode, a standby pre-installed `mita.service` is kept disabled (0 MB RAM, 0 ports)
		// until Mieru is enabled in the panel; wake `mita.service` on demand here.
		_, _, _ = e.runner.Run(ctx, "systemctl", "start", "mita.service")
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			statusOut, statusErr = e.checkStatus(ctx)
			if statusErr == nil {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	if statusErr != nil {
		return fmt.Errorf("attach to mita daemon (%s status): %w", e.bin, statusErr)
	}
	e.proxyRunning = isMitaProxyRunning(statusOut)

	// 2. Load base config from -config file, OR adopt the running mita's live
	//    config via `mita describe config` (pure Attach Mode).
	var baseCfg map[string]any
	loadedFromFile := false
	if e.opts.ConfigPath != "" {
		if data, err := os.ReadFile(e.opts.ConfigPath); err == nil {
			cfg, err := parseConfigObject(data)
			if err != nil {
				return fmt.Errorf("parse base config %q: %w", e.opts.ConfigPath, err)
			}
			baseCfg = cfg
			loadedFromFile = true
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read base config %q: %w", e.opts.ConfigPath, err)
		}
	}
	if baseCfg == nil {
		rawCfg, _, err := e.runner.Run(ctx, e.bin, "describe", "config")
		if err != nil {
			return fmt.Errorf("attach mode requires either -config or an existing mita config (`%s describe config` failed): %w", e.bin, err)
		}
		cfg, err := parseConfigObject(rawCfg)
		if err != nil {
			return fmt.Errorf("parse live mita config: %w", err)
		}
		baseCfg = cfg
	}

	// 3. Inject optional local SOCKS5 egress rate-limiting proxy.
	if e.opts.EgressProxy != nil {
		if injectEgressProxy(baseCfg, e.opts.EgressProxy) {
			// Official mita's `mita reload` updates users/listeners but not egress
			// or trafficPattern, and `mita start` can no-op or fail if mita
			// auto-started from the stale on-disk mita.conf.pb after `Start()`
			// transiently observed IDLE/STOPPED. Schedule a one-time stop+start on
			// the first config sync whenever egress changed so mita never stays
			// bound to an old egress port.
			e.needRestart = true
		}
	}
	// Official mita's `mita reload` ignores non-user changes such as
	// trafficPattern, mtu, or dns, and `mita describe config` reads persisted
	// disk state rather than the running proxy's memory.
	// Always honor an unfinished pending-restart marker (both -config and pure
	// attach modes, e.g. crash between `replace config` and `stop+start`).
	if !e.needRestart && e.hasPendingRestartMarker() {
		e.needRestart = true
	}
	// When attaching with an explicit -config file without an egress change or
	// pending marker that already schedules a restart:
	//  - if the proxy was observed IDLE (auto-start race), force stop+start;
	//  - otherwise compare against `mita describe config` and force stop+start on diff.
	if loadedFromFile && !e.needRestart {
		if !e.proxyRunning {
			e.needRestart = true
		} else {
			rawLive, _, err := e.runner.Run(ctx, e.bin, "describe", "config")
			if err != nil {
				e.needRestart = true
			} else if liveCfg, err := parseConfigObject(rawLive); err != nil {
				e.needRestart = true
			} else if !equalMitaNonUserConfig(liveCfg, baseCfg) {
				e.needRestart = true
			}
		}
	}
	e.baseConfig = baseCfg

	// 4. Seed baseline metrics on attach so historical lifetime bytes in mita
	//    from before mini-agent-shell attached are not double-billed.
	//    Skip when egress user-passthrough is active because egress/socks5
	//    directly accounts per-UUID bytes into TrafficHook.
	if e.opts.EgressProxy == nil || !e.opts.EgressProxy.UserPassthrough {
		if rawMetrics, _, err := e.runner.Run(ctx, e.bin, "get", "metrics"); err == nil {
			if initial, err := ParseMetricsJSON(rawMetrics); err == nil {
				e.tracker.Seed(initial)
				e.baselineSeeded = true
			}
		}
	}

	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	cmd := e.managedCmd
	e.managedCmd = nil
	stopDaemon := cmd == nil && e.opts.StopOnClose
	if stopDaemon {
		e.proxyRunning = false
	}
	e.mu.Unlock()

	// In Attach Mode (managedCmd == nil && !StopOnClose), leave the host systemd mita daemon untouched!
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	} else if stopDaemon {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _, _ = e.runner.Run(ctx, e.bin, "stop")
		_, _, _ = e.runner.Run(ctx, "systemctl", "stop", "mita.service")
	}
	return nil
}

func (e *Engine) InboundTags() []string {
	return []string{e.inboundTag}
}

func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	return e.ApplyUsersByInboundContext(context.Background(), usersByInbound, oldByInbound)
}
func (e *Engine) ApplyUsersByInboundContext(ctx context.Context, usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	next := usersByInbound[e.inboundTag]
	old := oldByInbound[e.inboundTag]
	if old == nil {
		old = map[int]panelapi.User{}
	}
	removed, added := core.UserChanges(old, next)

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.synced && len(removed) == 0 && len(added) == 0 && !e.needRestart {
		return nil
	}
	if e.baseConfig == nil {
		return fmt.Errorf("mita adapter not started")
	}

	cfg, err := cloneConfigMap(e.baseConfig)
	if err != nil {
		return fmt.Errorf("clone base mita config: %w", err)
	}
	mitaUsers, err := buildMitaUsers(next)
	if err != nil {
		return err
	}
	cfg["users"] = mitaUsers

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal mita config: %w", err)
	}

	tmpPath, err := writeTempConfig(data)
	if err != nil {
		return fmt.Errorf("write temporary mita config: %w", err)
	}
	defer os.Remove(tmpPath)

	if e.needRestart {
		// Persist a pending-restart marker BEFORE `mita replace config` overwrites
		// on-disk mita.conf.pb, so a crash or error before `mita stop && mita start`
		// cannot fool the next process's `mita describe config` check into skipping
		// the required restart. Abort before replace if the marker cannot be persisted.
		if err := e.markPendingRestart(); err != nil {
			return fmt.Errorf("persist mita pending restart marker: %w", err)
		}
	}

	if _, _, err := e.runner.Run(ctx, e.bin, "replace", "config", tmpPath); err != nil {
		return fmt.Errorf("apply mita config: %w", err)
	}

	if e.needRestart {
		if e.proxyRunning {
			if err := e.pollStatsLocked(ctx); err != nil {
				return fmt.Errorf("sample before mita stop: %w", err)
			}
		}
		if _, _, err := e.runner.Run(ctx, e.bin, "stop"); err != nil {
			// If mita was genuinely idle/stopped (never auto-started), tolerate a
			// non-zero `mita stop` exit and proceed to `mita start`.
			statusOut, statusErr := e.checkStatus(ctx)
			if statusErr != nil || isMitaProxyRunning(statusOut) {
				return fmt.Errorf("stop mita: %w", err)
			}
		}
		if _, _, err := e.runner.Run(ctx, e.bin, "start"); err != nil {
			return fmt.Errorf("restart mita proxy: %w", err)
		}
		e.clearPendingRestart()
		if e.opts.EgressProxy == nil || !e.opts.EgressProxy.UserPassthrough {
			if rawMetrics, _, err := e.runner.Run(ctx, e.bin, "get", "metrics"); err == nil {
				if current, err := ParseMetricsJSON(rawMetrics); err == nil {
					if e.baselineSeeded {
						e.tracker.ResetOnRestart(current)
					} else {
						e.tracker.Seed(current)
						e.baselineSeeded = true
					}
				}
			}
		}
		e.needRestart = false
		e.proxyRunning = true
	} else if e.proxyRunning {
		if _, _, err := e.runner.Run(ctx, e.bin, "reload"); err != nil {
			// If mita was stopped externally, try starting it cleanly.
			if _, _, startErr := e.runner.Run(ctx, e.bin, "start"); startErr != nil {
				return fmt.Errorf("reload mita (%v) and fallback start (%v) failed", err, startErr)
			}
		}
	} else {
		if _, _, err := e.runner.Run(ctx, e.bin, "start"); err != nil {
			// If already running, reload instead.
			if _, _, reloadErr := e.runner.Run(ctx, e.bin, "reload"); reloadErr != nil {
				return fmt.Errorf("start mita (%v) and fallback reload (%v) failed", err, reloadErr)
			}
		}
		e.proxyRunning = true
	}

	e.synced = true
	return nil
}

// PollStats pulls per-user cumulative counters via `mita get metrics` and adds
// monotonic deltas into TrafficHook for Xboard reporting and /stats queries.
// In egress user-passthrough mode, per-UUID bytes are accounted directly in
// egress/socks5, so PollStats is a no-op to prevent double-counting.
func (e *Engine) PollStats(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pollStatsLocked(ctx)
}

func (e *Engine) pollStatsLocked(ctx context.Context) error {
	if e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough {
		return nil
	}
	raw, _, err := e.runner.Run(ctx, e.bin, "get", "metrics")
	if err != nil {
		return err
	}
	parsed, err := ParseMetricsJSON(raw)
	if err != nil {
		return err
	}
	if !e.baselineSeeded {
		e.tracker.Seed(parsed)
		e.baselineSeeded = true
		return nil
	}
	e.tracker.Apply(parsed, e.hook, e.inboundTag)
	return nil
}

func (e *Engine) checkStatus(ctx context.Context) (string, error) {
	stdout, stderr, err := e.runner.Run(ctx, e.bin, "status")
	if err != nil {
		return "", err
	}
	return string(stdout) + "\n" + string(stderr), nil
}

func isMitaProxyRunning(statusOutput string) bool {
	lower := strings.ToLower(statusOutput)
	if strings.Contains(lower, "not running") || strings.Contains(lower, "idle") || strings.Contains(lower, "stopped") {
		return false
	}
	return strings.Contains(lower, "running")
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
	log.Printf("started managed external core via -exec-start (pid %d)", cmd.Process.Pid)
	return nil
}

func writeTempConfig(data []byte) (string, error) {
	f, err := os.CreateTemp("", "mini-agent-shell-mita-*.json")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (e *Engine) processIdentity() (int, uint64) {
	if e.procIDFn != nil {
		return e.procIDFn()
	}
	pid := e.ManagedPID()
	if pid > 0 && len(e.opts.ManagedArgs) > 0 {
		return core.ProcessIdentity(pid)
	}
	binary := e.bin
	return core.ExternalProcessIdentity(pid, binary)
}
func (e *Engine) ExportTrackerBaseline() (panelapi.TrackerBaseline, bool) {
	if e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough {
		return panelapi.TrackerBaseline{}, false
	}
	return e.tracker.Baseline(e.processIdentity())
}
func (e *Engine) pendingRestartMarkerPaths() (primary, fallback string) {
	cfgPath := strings.TrimSpace(e.opts.ConfigPath)
	envPath := strings.TrimSpace(os.Getenv("MITA_CONFIG_FILE"))
	sum := sha256.Sum256([]byte(
		e.bin + "\x00" + e.inboundTag + "\x00" + cfgPath + "\x00" + envPath + "\x00" + strings.TrimSpace(os.Getenv("MITA_UDS_PATH")),
	))
	fallback = filepath.Join(os.TempDir(), "mini-agent-shell-mita-"+hex.EncodeToString(sum[:8])+".restart-pending")
	if cfgPath != "" {
		return cfgPath + ".mita-restart-pending", fallback
	}
	if envPath != "" {
		return envPath + ".mita-restart-pending", fallback
	}
	return fallback, ""
}

func (e *Engine) hasPendingRestartMarker() bool {
	primary, fallback := e.pendingRestartMarkerPaths()
	for _, p := range []string{primary, fallback} {
		if p == "" {
			continue
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func (e *Engine) markPendingRestart() error {
	primary, fallback := e.pendingRestartMarkerPaths()
	if primary == "" {
		return nil
	}
	writeFn := e.markerWriteFn
	if writeFn == nil {
		writeFn = os.WriteFile
	}
	err := writeFn(primary, []byte("1\n"), 0o600)
	if err == nil {
		return nil
	}
	// Under systemd ProtectSystem=full/strict, /etc (where -config may live) is
	// mounted read-only. Fall back to a deterministic temp marker only when the
	// failure is read-only/permission AND primary is not an existing directory.
	if fallback != "" && (isReadOnlyFS(err) || errors.Is(err, os.ErrPermission)) {
		if info, statErr := os.Stat(primary); statErr == nil && info.IsDir() {
			return err
		}
		if fbErr := writeFn(fallback, []byte("1\n"), 0o600); fbErr == nil {
			return nil
		} else {
			return fmt.Errorf("primary %q (%v); fallback %q (%w)", primary, err, fallback, fbErr)
		}
	}
	return err
}

func (e *Engine) clearPendingRestart() {
	primary, fallback := e.pendingRestartMarkerPaths()
	for _, p := range []string{primary, fallback} {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && !isReadOnlyFS(err) && !errors.Is(err, os.ErrPermission) {
			log.Printf("clear mita pending restart marker: %v", err)
		}
	}
}

func (e *Engine) ImportTrackerBaseline(b panelapi.TrackerBaseline) {
	pid, start := e.processIdentity()
	if pid > 0 && start != 0 && pid == b.PID && start == b.StartTime {
		e.mu.Lock()
		e.tracker.ImportBaseline(b.Last)
		e.baselineSeeded = true
		e.mu.Unlock()
	}
	// When mita daemon PID/StartTime changed, preserve the baseline seeded in
	// Start() (or defer seeding to the first successful PollStats if Start()
	// failed to sample metrics) so restored metrics.pb counters are never
	// double-billed.
}
