package xray

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const (
	cliArgBatchSize              = 100
	defaultFullReconcileInterval = 5 * time.Minute
)

func init() {
	core.RegisterDriver(NewDriver(), "xray-core", "vless")
}

// Driver implements core.Driver for attaching to an already-installed official
// `xray` binary on the host via its built-in gRPC CLI (`xray api ...`).
type Driver struct {
	runner Runner
}

var _ core.Driver = Driver{}

func NewDriver() Driver {
	return Driver{runner: execRunner{}}
}

func (Driver) Name() string {
	return "xray"
}

func (Driver) DefaultNodeType() string {
	return "vless"
}

func (Driver) DefaultInboundTag() string {
	return defaultInboundTag
}

func (Driver) Capabilities() core.BuildCapabilities {
	return core.BuildCapabilities{
		BuildID:             "sidecar-xray",
		CoreType:            "xray",
		Mode:                "sidecar",
		VLESSInbound:        true,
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

// Engine attaches to an official host `xray` daemon via its built-in API CLI
// (`xray api lsi/inbounduser/inboundusercount/adu/rmu/statsquery/ado/rmo/adrules/rmrules/lsrules/lso`)
// and optionally routes egress through the shell's local SOCKS5 control hub —
// including zero-patch native per-user SOCKS5 outbounds & routing rules when
// UserPassthrough is enabled.
type Engine struct {
	opts                  core.AttachOptions
	bin                   string
	apiAddr               string
	hook                  *core.TrafficHook
	runner                Runner
	tracker               *MetricsTracker
	startRetryTimeout     time.Duration
	startRetryInterval    time.Duration
	fullReconcileInterval time.Duration
	nowFn                 func() time.Time

	mu                  sync.Mutex
	inbounds            map[string]inboundMeta
	inboundOrder        []string
	liveUsers           map[string]map[string]liveInboundUser // tag -> live users snapshot before reconciliation
	synced              map[string]bool                       // tag -> whether full reconciliation completed
	dirtyInbounds       map[string]bool                       // tag -> prior user RPC failed; force live re-fetch next tick
	lastFullReconcileAt map[string]time.Time                  // tag -> last completed full inbound user reconciliation
	egressUsers         map[string]struct{}                   // emails with dynamically injected per-user outbound+rule
	egressDirty         bool                                  // prior egress RPC failed; force live lsrules/lso reconcile next tick
	lastEgressCheckAt   time.Time                             // last completed live egress verification/reconciliation
	dollarUser          bool                                  // optional O(1) "$USER" mode for patched xray (XRAY_EGRESS_DOLLAR_USER=1)
	managedCmd          *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngineWithRunner(opts core.AttachOptions, hook *core.TrafficHook, runner Runner) (*Engine, error) {
	var startRetryTimeout time.Duration
	if runner == nil {
		runner = execRunner{}
	}
	if _, isExec := runner.(execRunner); isExec {
		startRetryTimeout = 5 * time.Second
	}
	bin := strings.TrimSpace(opts.BinaryPath)
	if bin == "" {
		bin = "xray"
	}
	apiAddr := strings.TrimSpace(opts.APIAddr)
	return &Engine{
		opts:                  opts,
		bin:                   bin,
		apiAddr:               apiAddr,
		hook:                  hook,
		runner:                runner,
		tracker:               NewMetricsTracker(),
		startRetryTimeout:     startRetryTimeout,
		startRetryInterval:    250 * time.Millisecond,
		fullReconcileInterval: defaultFullReconcileInterval,
		nowFn:                 time.Now,
		inbounds:              make(map[string]inboundMeta),
		liveUsers:             make(map[string]map[string]liveInboundUser),
		synced:                make(map[string]bool),
		dirtyInbounds:         make(map[string]bool),
		lastFullReconcileAt:   make(map[string]time.Time),
		egressUsers:           make(map[string]struct{}),
		dollarUser:            strings.TrimSpace(os.Getenv("XRAY_EGRESS_DOLLAR_USER")) == "1",
	}, nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	ctx := e.opts.StartContext()

	// 1. Inspect optional static -config file to auto-detect api.listen and
	//    per-inbound metadata (flow, method, server key) for empty-client inbounds.
	var cfgMeta configFileMeta
	if e.opts.ConfigPath != "" {
		if data, err := os.ReadFile(e.opts.ConfigPath); err == nil {
			parsed, err := parseConfigFileMeta(data)
			if err != nil {
				return fmt.Errorf("parse xray config %q: %w", e.opts.ConfigPath, err)
			}
			cfgMeta = parsed
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read xray config %q: %w", e.opts.ConfigPath, err)
		}
	}
	if e.apiAddr == "" {
		if cfgMeta.APIAddr != "" {
			e.apiAddr = cfgMeta.APIAddr
		} else {
			e.apiAddr = defaultAPIAddr
		}
	}

	// 2. Verify host xray gRPC API is reachable via `xray api lsi`; optionally
	//    launch via -exec-start if configured, or briefly wait in attach mode
	//    when systemd restarts xray and this sidecar together.
	lsiOut, lsiErr := e.runAPI(ctx, "lsi")
	if lsiErr == nil && len(e.opts.ManagedArgs) > 0 {
		return fmt.Errorf("generated Xray API address is already occupied")
	}
	if lsiErr != nil && e.opts.HasStartCommand() {
		if err := e.launchExecStart(); err != nil {
			return fmt.Errorf("launch xray via -exec-start: %w", err)
		}
		lsiOut, lsiErr = e.waitForAPIReadyLocked(ctx, 5*time.Second)
	} else if lsiErr != nil && e.startRetryTimeout > 0 {
		lsiOut, lsiErr = e.waitForAPIReadyLocked(ctx, e.startRetryTimeout)
	}
	if lsiErr != nil {
		return fmt.Errorf("attach to xray API at %s (%s api lsi): %w", e.apiAddr, e.bin, lsiErr)
	}

	discovered, err := parseListInboundsJSON(lsiOut)
	if err != nil {
		return fmt.Errorf("discover live xray inbounds: %w", err)
	}

	// Merge static config metadata where live `lsi` doesn't carry flow/method/port/network.
	byTag := make(map[string]inboundMeta, len(discovered))
	order := make([]string, 0, len(discovered))
	for _, m := range discovered {
		if cm, ok := cfgMeta.Inbounds[m.Tag]; ok {
			if m.Port == 0 {
				m.Port = cm.Port
			}
			if !m.FlowExplicit && cm.FlowExplicit {
				m.Flow = cm.Flow
				m.FlowExplicit = true
			} else if m.Flow == "" && cm.Flow != "" {
				m.Flow = cm.Flow
			}
			if m.Decryption == "" {
				m.Decryption = cm.Decryption
			}
			if m.Method == "" {
				m.Method = cm.Method
			}
			if m.ServerKey == "" {
				m.ServerKey = cm.ServerKey
			}
			if m.Network == "" {
				m.Network = cm.Network
			}
			if !m.IsReality {
				m.IsReality = cm.IsReality
			}
		}
		byTag[m.Tag] = m
		order = append(order, m.Tag)
	}

	// If -inbound-tag explicitly targets one discovered inbound, scope management to it.
	if targetTag := strings.TrimSpace(e.opts.InboundTag); targetTag != "" {
		if m, ok := byTag[targetTag]; ok {
			byTag = map[string]inboundMeta{targetTag: m}
			order = []string{targetTag}
		}
	}

	if len(order) == 0 {
		return fmt.Errorf("no manageable proxy inbounds discovered from xray API %s (ensure api HandlerService/StatsService/RoutingService and at least one inbound exist)", e.apiAddr)
	}

	// 3. Snapshot existing live users per inbound so first panel sync can cleanly
	//    remove stale users, heal mismatched VLESS flows, and avoid duplicate adds.
	for _, tag := range order {
		rawUsers, err := e.runAPI(ctx, "inbounduser", "-tag="+tag)
		if err == nil {
			if existing, parseErr := parseInboundUsersJSON(rawUsers); parseErr == nil {
				e.liveUsers[tag] = existing
			}
		}
	}

	// Finalize per-inbound VLESS flow precedence:
	//   1. Authoritative panel override (InboundFlows[tag] or single-inbound DefaultVLESSFlow)
	//   2. Explicit flow from live `lsi` users/clients or static `-config`
	//   3. Non-empty live flow observed in `xray api inbounduser`
	//   4. REALITY + raw TCP heuristic ("xtls-rprx-vision", including with VLESS Encryption)
	for _, tag := range order {
		m := byTag[tag]
		if m.Protocol == "vless" {
			if !m.FlowExplicit {
				for _, u := range e.liveUsers[tag] {
					if u.Flow != "" {
						m.Flow = u.Flow
						m.FlowExplicit = true
						break
					}
				}
			}
			if !m.FlowExplicit {
				if m.IsReality && isVisionCapableNetwork(m.Network) {
					m.Flow = "xtls-rprx-vision"
				} else {
					m.Flow = ""
				}
			}
			if ov, ok := e.opts.InboundFlows[tag]; ok && ov.Set {
				m.Flow = strings.TrimSpace(ov.Flow)
				m.FlowExplicit = true
			} else if len(order) == 1 && e.opts.DefaultVLESSFlow.Set {
				m.Flow = strings.TrimSpace(e.opts.DefaultVLESSFlow.Flow)
				m.FlowExplicit = true
			}
			if !isVisionCapableNetwork(m.Network) && strings.EqualFold(m.Flow, "xtls-rprx-vision") {
				m.Flow = ""
			}
			byTag[tag] = m
		}
	}

	e.inbounds = byTag
	e.inboundOrder = order

	// 4. Clean up any stale mini-agent-shell-* routing rules & outbounds left
	//    over from a previous shell run, then hot-inject shared egress if needed.
	if e.opts.EgressProxy != nil {
		e.cleanupStaleEgressLocked(ctx)
		if !e.isNativePerUserEgress() {
			if err := e.injectSharedEgressLocked(ctx, e.sharedEgressAuthUser()); err != nil {
				return fmt.Errorf("inject xray egress proxy: %w", err)
			}
		}
		e.egressDirty = false
		e.lastEgressCheckAt = e.now()
	}

	// 5. Seed baseline user stats on attach so pre-attach historical bytes in
	//    xray are not double-billed. Skip in UserPassthrough mode because
	//    egress/socks5 directly accounts per-UUID bytes into TrafficHook.
	if !e.egressAccountsTraffic() {
		if rawStats, err := e.runAPI(ctx, "statsquery", "-pattern", "user>>>"); err == nil {
			if initial, parseErr := ParseStatsJSON(rawStats); parseErr == nil {
				e.tracker.Seed(initial)
			}
		}
	}

	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	cmd := e.managedCmd
	e.managedCmd = nil
	hasEgress := e.opts.EgressProxy != nil && len(e.inboundOrder) > 0
	e.mu.Unlock()

	// Cleanly detach our dynamic routing rules and SOCKS5 outbounds so an
	// externally-managed host systemd xray never routes into a closed port.
	if hasEgress && cmd == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		e.mu.Lock()
		e.cleanupStaleEgressLocked(ctx)
		e.egressUsers = make(map[string]struct{})
		e.mu.Unlock()
		cancel()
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

type inboundSyncPlan struct {
	tag                string
	meta               inboundMeta
	wasFullSync        bool
	desiredByEmail     map[string]panelapi.User
	desiredOrder       []string
	toRemoveEmails     []string
	toAddUsers         []panelapi.User
	egressRemoveEmails []string
	egressAddUsers     []panelapi.User
}

func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	return e.ApplyUsersByInboundContext(context.Background(), usersByInbound, oldByInbound)
}
func (e *Engine) ApplyUsersByInboundContext(ctx context.Context, usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	perUserEgress := e.isNativePerUserEgress()
	anyInboundDrifted := false
	metricsReconciled := false

	plans := make([]inboundSyncPlan, 0, len(e.inboundOrder))
	desiredUsersByTag := make(map[string]map[string]panelapi.User, len(e.inboundOrder))
	desiredOrderByTag := make(map[string][]string, len(e.inboundOrder))

	// Stage 1: Probe live Xray state and compute per-inbound sync plans.
	// - Fast path (every tick): lightweight `inboundusercount` check (including
	//   when expectedLiveCount == 0 so stray users on empty panels are caught).
	// - Full reconciliation fallback: triggered on initial sync, count drift,
	//   prior RPC failure (`dirtyInbounds`), or periodic `fullReconcileInterval`
	//   (catches same-count set drift such as {A,B} vs {A,C} and flow drift).
	for _, tag := range e.inboundOrder {
		meta := e.inbounds[tag]
		next := usersByInbound[tag]
		old := oldByInbound[tag]
		if old == nil {
			old = map[int]panelapi.User{}
		}

		desiredByEmail := make(map[string]panelapi.User, len(next))
		desiredOrder := make([]string, 0, len(next))
		for _, u := range next {
			em := e.userEmailLocked(tag, u)
			if em == "" {
				continue
			}
			if _, dup := desiredByEmail[em]; dup {
				continue
			}
			desiredByEmail[em] = u
			desiredOrder = append(desiredOrder, em)
		}
		desiredUsersByTag[tag] = desiredByEmail
		desiredOrderByTag[tag] = desiredOrder

		expectedLiveCount := e.countUniqueEmailsMapLocked(tag, old)

		needLiveFetch := false
		var fallbackLive map[string]liveInboundUser
		liveCount := -1

		if e.synced[tag] {
			needLiveFetch = e.dirtyInbounds[tag] ||
				(e.fullReconcileInterval > 0 && now.Sub(e.lastFullReconcileAt[tag]) >= e.fullReconcileInterval)

			if !needLiveFetch {
				var err error
				liveCount, fallbackLive, err = e.queryLiveInboundUserCountLocked(ctx, tag)
				if err != nil {
					return fmt.Errorf("xray probe live user count for %q: %w", tag, err)
				}
				if liveCount != expectedLiveCount {
					log.Printf("xray inbound %q: live user count drift detected (live=%d, expected=%d); reconciling state", tag, liveCount, expectedLiveCount)
					needLiveFetch = true
					anyInboundDrifted = true
				}
			}
		} else if e.dirtyInbounds[tag] || e.liveUsers[tag] == nil {
			needLiveFetch = true
		}

		if needLiveFetch {
			if fallbackLive != nil {
				e.liveUsers[tag] = fallbackLive
				liveCount = len(fallbackLive)
			} else {
				live, err := e.fetchLiveUsersLocked(ctx, tag)
				if err != nil {
					return fmt.Errorf("xray fetch live users for %q during reconcile: %w", tag, err)
				}
				e.liveUsers[tag] = live
				liveCount = len(live)
			}
			if liveCount == 0 && expectedLiveCount > 0 {
				anyInboundDrifted = true
				if !e.egressAccountsTraffic() && !metricsReconciled {
					if rawStats, err := e.runAPI(ctx, "statsquery", "-pattern", "user>>>"); err == nil {
						if currentStats, parseErr := ParseStatsJSON(rawStats); parseErr == nil {
							e.tracker.ResetOnRestart(currentStats)
							metricsReconciled = true
						}
					}
				}
			}
			e.synced[tag] = false
			e.dirtyInbounds[tag] = true
		}

		plan := inboundSyncPlan{
			tag:            tag,
			meta:           meta,
			desiredByEmail: desiredByEmail,
			desiredOrder:   desiredOrder,
		}

		if !e.synced[tag] {
			plan.wasFullSync = true
			live := e.liveUsers[tag]
			for existingEmail := range live {
				if _, keep := desiredByEmail[existingEmail]; !keep {
					plan.toRemoveEmails = append(plan.toRemoveEmails, existingEmail)
				}
			}
			if perUserEgress {
				for em := range e.egressUsers {
					if !e.emailBelongsToInboundLocked(tag, em) {
						continue
					}
					if _, keep := desiredByEmail[em]; !keep {
						plan.egressRemoveEmails = append(plan.egressRemoveEmails, em)
					}
				}
				sort.Strings(plan.egressRemoveEmails)
			}

			var changedEmails map[string]bool
			if len(old) > 0 {
				removed, _ := core.UserChanges(old, next)
				if len(removed) > 0 {
					changedEmails = make(map[string]bool, len(removed))
					for _, u := range removed {
						if em := e.userEmailLocked(tag, u); em != "" {
							changedEmails[em] = true
						}
					}
				}
			}

			flowMismatchCount := 0
			for _, em := range desiredOrder {
				u := desiredByEmail[em]
				existing, exists := live[em]
				if !exists {
					plan.toAddUsers = append(plan.toAddUsers, u)
				} else {
					flowMismatch := meta.Protocol == "vless" && existing.HasAccount && existing.Flow != meta.Flow
					credMismatch := changedEmails[em] || liveUserCredentialMismatch(meta, existing, u)
					if flowMismatch || credMismatch {
						// Reconcile existing live user whose active flow or credentials differ
						// from the desired inbound state (e.g. rotated password or healed flow).
						plan.toRemoveEmails = append(plan.toRemoveEmails, em)
						plan.toAddUsers = append(plan.toAddUsers, u)
						if flowMismatch {
							flowMismatchCount++
						}
					}
				}
				if perUserEgress {
					if _, hasRule := e.egressUsers[em]; !hasRule {
						plan.egressAddUsers = append(plan.egressAddUsers, u)
					}
				}
			}
			sort.Strings(plan.toRemoveEmails)
			if flowMismatchCount > 0 {
				log.Printf("xray inbound %q: reconciling %d existing user(s) to flow=%q", tag, flowMismatchCount, meta.Flow)
			}
		} else {
			removed, added := core.UserChanges(old, next)
			for _, u := range removed {
				if em := e.userEmailLocked(tag, u); em != "" {
					plan.toRemoveEmails = append(plan.toRemoveEmails, em)
					if perUserEgress {
						plan.egressRemoveEmails = append(plan.egressRemoveEmails, em)
					}
				}
			}
			plan.toAddUsers = added
			if perUserEgress {
				plan.egressAddUsers = added
			}
		}

		plans = append(plans, plan)
	}

	// Decide whether independent full egress reconciliation should run across
	// ALL managed inbounds this tick (decoupled from per-inbound user counts).
	needFullEgressSync := false
	if e.opts.EgressProxy != nil {
		if e.egressDirty || anyInboundDrifted ||
			(e.fullReconcileInterval > 0 && (e.lastEgressCheckAt.IsZero() || now.Sub(e.lastEgressCheckAt) >= e.fullReconcileInterval)) {
			needFullEgressSync = true
		}
	}

	// Stage 2: Remove revoked/mismatched inbound users FIRST (rmu) so no active
	// sessions route into about-to-be-removed egress outbounds.
	for i := range plans {
		p := &plans[i]
		if len(p.toRemoveEmails) > 0 {
			e.dirtyInbounds[p.tag] = true
			if err := e.removeInboundUsersLocked(ctx, p.tag, p.toRemoveEmails); err != nil {
				return fmt.Errorf("xray remove users from %q: %w", p.tag, err)
			}
		}
	}

	// Stage 3: Reconcile or incrementally apply dynamic egress rules & outbounds
	// BEFORE adding inbound users (ado -> adrules -> adu) so newly accepted users
	// never bypass the local SOCKS5 hub.
	if e.opts.EgressProxy != nil {
		if needFullEgressSync {
			if perUserEgress {
				if err := e.reconcileAllPerUserEgressLocked(ctx, desiredUsersByTag, desiredOrderByTag); err != nil {
					e.egressDirty = true
					return fmt.Errorf("xray reconcile per-user egress: %w", err)
				}
			} else {
				if err := e.ensureSharedEgressLocked(ctx); err != nil {
					e.egressDirty = true
					return fmt.Errorf("xray reconcile shared egress: %w", err)
				}
			}
			e.egressDirty = false
			e.lastEgressCheckAt = now
		} else if perUserEgress {
			for i := range plans {
				p := &plans[i]
				if len(p.egressRemoveEmails) > 0 {
					e.egressDirty = true
					if err := e.removePerUserEgressLocked(ctx, p.egressRemoveEmails); err != nil {
						return fmt.Errorf("xray remove per-user egress for %q: %w", p.tag, err)
					}
					e.egressDirty = false
				}
				if len(p.egressAddUsers) > 0 {
					e.egressDirty = true
					if err := e.addPerUserEgressLocked(ctx, p.tag, p.egressAddUsers); err != nil {
						return fmt.Errorf("xray add per-user egress for %q: %w", p.tag, err)
					}
					e.egressDirty = false
				}
			}
		}
	}

	// Stage 4: Add new/recovered inbound users (adu) and mark state clean.
	for i := range plans {
		p := &plans[i]
		if len(p.toAddUsers) > 0 {
			e.dirtyInbounds[p.tag] = true
			if err := e.addInboundUsersLocked(ctx, p.meta, p.toAddUsers); err != nil {
				return fmt.Errorf("xray add users to %q: %w", p.tag, err)
			}
		}
		delete(e.dirtyInbounds, p.tag)
		e.synced[p.tag] = true
		delete(e.liveUsers, p.tag)
		if p.wasFullSync {
			e.lastFullReconcileAt[p.tag] = now
		}
	}
	return nil
}

// PollStats pulls per-user cumulative counters via `xray api statsquery` and
// applies monotonic deltas into TrafficHook. In UserPassthrough mode this is a
// no-op because egress/socks5 directly counts per-UUID traffic.
func (e *Engine) PollStats(ctx context.Context) error {
	if e.egressAccountsTraffic() {
		return nil
	}
	raw, err := e.runAPI(ctx, "statsquery", "-pattern", "user>>>")
	if err != nil {
		return err
	}
	parsed, err := ParseStatsJSON(raw)
	if err != nil {
		return err
	}
	defaultTag := defaultInboundTag
	e.mu.Lock()
	if len(e.inboundOrder) > 0 {
		defaultTag = e.inboundOrder[0]
	}
	e.mu.Unlock()
	e.tracker.Apply(parsed, e.hook, defaultTag)
	return nil
}

func (e *Engine) egressAccountsTraffic() bool {
	return e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough
}

func (e *Engine) isNativePerUserEgress() bool {
	return e.opts.EgressProxy != nil && e.opts.EgressProxy.UserPassthrough && !e.dollarUser
}

func (e *Engine) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *Engine) sharedEgressAuthUser() string {
	if e.opts.EgressProxy == nil {
		return ""
	}
	if e.opts.EgressProxy.UserPassthrough && e.dollarUser {
		return "$USER"
	}
	return e.opts.EgressProxy.Username
}

func (e *Engine) waitForAPIReadyLocked(ctx context.Context, timeout time.Duration) ([]byte, error) {
	interval := e.startRetryInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	var out []byte
	var err error
	for {
		out, err = e.runAPI(ctx, "lsi")
		if err == nil {
			return out, nil
		}
		if time.Now().After(deadline) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func (e *Engine) countUniqueEmailsMapLocked(tag string, users map[int]panelapi.User) int {
	if len(users) == 0 {
		return 0
	}
	seen := make(map[string]struct{}, len(users))
	for _, u := range users {
		if em := e.userEmailLocked(tag, u); em != "" {
			seen[em] = struct{}{}
		}
	}
	return len(seen)
}

func (e *Engine) emailBelongsToInboundLocked(tag, email string) bool {
	if len(e.inboundOrder) <= 1 {
		return true
	}
	return strings.HasPrefix(email, tag+"|")
}

// queryLiveInboundUserCountLocked probes an inbound's live user count via the
// lightweight `xray api inboundusercount -tag=...` RPC. If an older host xray
// binary lacks `inboundusercount`, it transparently falls back to `inbounduser`
// and returns the already-fetched user map to avoid a duplicate RPC.
func (e *Engine) queryLiveInboundUserCountLocked(ctx context.Context, tag string) (int, map[string]liveInboundUser, error) {
	raw, err := e.runAPI(ctx, "inboundusercount", "-tag="+tag)
	if err == nil {
		if count, parseErr := parseInboundUserCountJSON(raw); parseErr == nil {
			return count, nil, nil
		}
	}
	live, fbErr := e.fetchLiveUsersLocked(ctx, tag)
	if fbErr != nil {
		if err != nil {
			return 0, nil, err
		}
		return 0, nil, fbErr
	}
	return len(live), live, nil
}

func (e *Engine) fetchLiveUsersLocked(ctx context.Context, tag string) (map[string]liveInboundUser, error) {
	rawUsers, err := e.runAPI(ctx, "inbounduser", "-tag="+tag)
	if err != nil {
		return nil, err
	}
	return parseInboundUsersJSON(rawUsers)
}

// reconcileAllPerUserEgressLocked performs ground-truth reconciliation of all
// managed per-user SOCKS5 outbounds & routing rules across EVERY inbound,
// independent of inbound user counts. It removes any stale or half-present
// orphan `mini-agent-shell-*` rules/outbounds (including leftovers from a prior
// partial `ado`/`adrules` failure), then adds any missing pairs in `ado -> adrules`
// order and rebuilds `e.egressUsers` only once all RPCs succeed.
func (e *Engine) reconcileAllPerUserEgressLocked(
	ctx context.Context,
	desiredUsersByTag map[string]map[string]panelapi.User,
	desiredOrderByTag map[string][]string,
) error {
	rawRules, err := e.runAPI(ctx, "lsrules")
	if err != nil {
		return fmt.Errorf("lsrules: %w", err)
	}
	ruleTags, err := parseListRulesJSON(rawRules, egressTagPrefix)
	if err != nil {
		return err
	}
	rawOuts, err := e.runAPI(ctx, "lso")
	if err != nil {
		return fmt.Errorf("lso: %w", err)
	}
	outTags, err := parseListOutboundsJSON(rawOuts, egressTagPrefix)
	if err != nil {
		return err
	}

	liveRules := make(map[string]bool, len(ruleTags))
	for _, rt := range ruleTags {
		liveRules[rt] = true
	}
	liveOuts := make(map[string]bool, len(outTags))
	for _, ot := range outTags {
		liveOuts[ot] = true
	}

	type desiredEntry struct {
		tag   string
		email string
		rTag  string
		oTag  string
	}
	desired := make([]desiredEntry, 0)
	completeRuleTags := make(map[string]bool)
	completeOutTags := make(map[string]bool)
	desiredEmailSet := make(map[string]struct{})

	for _, tag := range e.inboundOrder {
		byEmail := desiredUsersByTag[tag]
		for _, em := range desiredOrderByTag[tag] {
			if _, ok := byEmail[em]; !ok {
				continue
			}
			rt := egressUserRuleTag(em)
			ot := egressUserOutboundTag(em)
			desired = append(desired, desiredEntry{tag: tag, email: em, rTag: rt, oTag: ot})
			desiredEmailSet[em] = struct{}{}
			if liveRules[rt] && liveOuts[ot] {
				completeRuleTags[rt] = true
				completeOutTags[ot] = true
			}
		}
	}

	// Any managed rule/outbound that is NOT part of a complete desired pair
	// (either stale/revoked or a half-present orphan from a partial failure)
	// must be removed before re-adding missing pairs.
	var removeRules []string
	for _, rt := range ruleTags {
		if !completeRuleTags[rt] {
			removeRules = append(removeRules, rt)
		}
	}
	var removeOuts []string
	for _, ot := range outTags {
		if !completeOutTags[ot] {
			removeOuts = append(removeOuts, ot)
		}
	}
	sort.Strings(removeRules)
	sort.Strings(removeOuts)
	if len(removeRules) > 0 {
		if err := e.removeBatchedLocked(ctx, "rmrules", removeRules); err != nil {
			return fmt.Errorf("cleanup stale/orphan egress rules: %w", err)
		}
	}
	if len(removeOuts) > 0 {
		if err := e.removeBatchedLocked(ctx, "rmo", removeOuts); err != nil {
			return fmt.Errorf("cleanup stale/orphan egress outbounds: %w", err)
		}
	}

	// Build missing per-user outbound + rule specs across all inbounds.
	ep := e.opts.EgressProxy
	var outSpecs []socksOutboundSpec
	var ruleSpecs []routeRuleSpec
	for _, d := range desired {
		if completeRuleTags[d.rTag] && completeOutTags[d.oTag] {
			continue
		}
		outSpecs = append(outSpecs, socksOutboundSpec{
			Tag:      d.oTag,
			Host:     ep.Host,
			Port:     ep.Port,
			Username: d.email,
			Password: ep.Password,
		})
		ruleSpecs = append(ruleSpecs, routeRuleSpec{
			RuleTag:     d.rTag,
			InboundTags: []string{d.tag},
			Users:       []string{d.email},
			OutboundTag: d.oTag,
		})
	}
	if len(outSpecs) > 0 {
		log.Printf("xray egress: reconciling %d missing per-user egress route(s) across %d inbound(s)", len(outSpecs), len(e.inboundOrder))
		outPayload, err := buildAddOutboundsPayload(outSpecs)
		if err != nil {
			return err
		}
		outPath, err := writeTempJSON(outPayload)
		if err != nil {
			return err
		}
		defer os.Remove(outPath)
		if _, err := e.runAPI(ctx, "ado", outPath); err != nil {
			return fmt.Errorf("ado reconciled per-user outbounds: %w", err)
		}

		rulePayload, err := buildAddRulesPayload(ruleSpecs)
		if err != nil {
			return err
		}
		rulePath, err := writeTempJSON(rulePayload)
		if err != nil {
			return err
		}
		defer os.Remove(rulePath)
		if _, err := e.runAPI(ctx, "adrules", "-append", rulePath); err != nil {
			return fmt.Errorf("adrules reconciled per-user rules: %w", err)
		}
	}

	e.egressUsers = desiredEmailSet
	return nil
}

// ensureSharedEgressLocked verifies that the shared SOCKS5 egress outbound and
// routing rule still exist in live Xray (re-injecting them if missing or half-present).
func (e *Engine) ensureSharedEgressLocked(ctx context.Context) error {
	rawRules, err := e.runAPI(ctx, "lsrules")
	if err != nil {
		return fmt.Errorf("lsrules: %w", err)
	}
	ruleTags, err := parseListRulesJSON(rawRules, egressTagPrefix)
	if err != nil {
		return err
	}
	rawOuts, err := e.runAPI(ctx, "lso")
	if err != nil {
		return fmt.Errorf("lso: %w", err)
	}
	outTags, err := parseListOutboundsJSON(rawOuts, egressTagPrefix)
	if err != nil {
		return err
	}

	hasRule := false
	for _, rt := range ruleTags {
		if rt == sharedEgressRuleTag {
			hasRule = true
			break
		}
	}
	hasOut := false
	for _, ot := range outTags {
		if ot == sharedEgressOutTag {
			hasOut = true
			break
		}
	}
	if hasRule && hasOut {
		return nil
	}
	log.Printf("xray egress: shared egress missing (rule=%v outbound=%v); re-injecting", hasRule, hasOut)
	if hasRule {
		if err := e.removeBatchedLocked(ctx, "rmrules", []string{sharedEgressRuleTag}); err != nil {
			return fmt.Errorf("cleanup partial shared egress rule: %w", err)
		}
	}
	if hasOut {
		if err := e.removeBatchedLocked(ctx, "rmo", []string{sharedEgressOutTag}); err != nil {
			return fmt.Errorf("cleanup partial shared egress outbound: %w", err)
		}
	}
	return e.injectSharedEgressLocked(ctx, e.sharedEgressAuthUser())
}

func (e *Engine) userEmailLocked(tag string, u panelapi.User) string {
	key := resolveXrayUserKey(u)
	if key == "" {
		return ""
	}
	if len(e.inboundOrder) > 1 {
		return tag + "|" + key
	}
	return key
}

func resolveXrayUserKey(u panelapi.User) string {
	if strings.TrimSpace(u.UUID) != "" {
		return strings.TrimSpace(u.UUID)
	}
	if strings.TrimSpace(u.Name) != "" {
		return strings.TrimSpace(u.Name)
	}
	if u.ID > 0 {
		return strconv.Itoa(u.ID)
	}
	return ""
}

func (e *Engine) addInboundUsersLocked(ctx context.Context, meta inboundMeta, users []panelapi.User) error {
	payload, err := buildAddUsersPayload(meta, users, func(u panelapi.User) string {
		return e.userEmailLocked(meta.Tag, u)
	})
	if err != nil || len(payload) == 0 {
		return err
	}
	tmpPath, err := writeTempJSON(payload)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)
	_, err = e.runAPI(ctx, "adu", tmpPath)
	return err
}

func (e *Engine) removeInboundUsersLocked(ctx context.Context, tag string, emails []string) error {
	for start := 0; start < len(emails); start += cliArgBatchSize {
		end := start + cliArgBatchSize
		if end > len(emails) {
			end = len(emails)
		}
		args := make([]string, 0, 1+(end-start))
		args = append(args, "-tag="+tag)
		args = append(args, emails[start:end]...)
		if _, err := e.runAPI(ctx, "rmu", args...); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) injectSharedEgressLocked(ctx context.Context, authUser string) error {
	ep := e.opts.EgressProxy
	outPayload, err := buildAddOutboundsPayload([]socksOutboundSpec{
		{
			Tag:      sharedEgressOutTag,
			Host:     ep.Host,
			Port:     ep.Port,
			Username: authUser,
			Password: ep.Password,
		},
	})
	if err != nil {
		return err
	}
	outPath, err := writeTempJSON(outPayload)
	if err != nil {
		return err
	}
	defer os.Remove(outPath)
	if _, err := e.runAPI(ctx, "ado", outPath); err != nil {
		return fmt.Errorf("add shared egress outbound: %w", err)
	}

	rulePayload, err := buildAddRulesPayload([]routeRuleSpec{
		{
			RuleTag:     sharedEgressRuleTag,
			InboundTags: append([]string(nil), e.inboundOrder...),
			OutboundTag: sharedEgressOutTag,
		},
	})
	if err != nil {
		return err
	}
	rulePath, err := writeTempJSON(rulePayload)
	if err != nil {
		return err
	}
	defer os.Remove(rulePath)
	if _, err := e.runAPI(ctx, "adrules", "-append", rulePath); err != nil {
		return fmt.Errorf("add shared egress rule: %w", err)
	}
	return nil
}

func (e *Engine) addPerUserEgressLocked(ctx context.Context, tag string, users []panelapi.User) error {
	ep := e.opts.EgressProxy
	outSpecs := make([]socksOutboundSpec, 0, len(users))
	ruleSpecs := make([]routeRuleSpec, 0, len(users))
	emails := make([]string, 0, len(users))

	for _, u := range users {
		em := e.userEmailLocked(tag, u)
		if em == "" {
			continue
		}
		if _, exists := e.egressUsers[em]; exists {
			continue
		}
		outTag := egressUserOutboundTag(em)
		ruleTag := egressUserRuleTag(em)
		outSpecs = append(outSpecs, socksOutboundSpec{
			Tag:      outTag,
			Host:     ep.Host,
			Port:     ep.Port,
			Username: em,
			Password: ep.Password,
		})
		ruleSpecs = append(ruleSpecs, routeRuleSpec{
			RuleTag:     ruleTag,
			InboundTags: []string{tag},
			Users:       []string{em},
			OutboundTag: outTag,
		})
		emails = append(emails, em)
	}
	if len(outSpecs) == 0 {
		return nil
	}

	outPayload, err := buildAddOutboundsPayload(outSpecs)
	if err != nil {
		return err
	}
	outPath, err := writeTempJSON(outPayload)
	if err != nil {
		return err
	}
	defer os.Remove(outPath)
	if _, err := e.runAPI(ctx, "ado", outPath); err != nil {
		return fmt.Errorf("ado per-user outbounds: %w", err)
	}

	rulePayload, err := buildAddRulesPayload(ruleSpecs)
	if err != nil {
		return err
	}
	rulePath, err := writeTempJSON(rulePayload)
	if err != nil {
		return err
	}
	defer os.Remove(rulePath)
	if _, err := e.runAPI(ctx, "adrules", "-append", rulePath); err != nil {
		return fmt.Errorf("adrules per-user rules: %w", err)
	}

	for _, em := range emails {
		e.egressUsers[em] = struct{}{}
	}
	return nil
}

func (e *Engine) removePerUserEgressLocked(ctx context.Context, emails []string) error {
	ruleTags := make([]string, 0, len(emails))
	outTags := make([]string, 0, len(emails))
	removed := make([]string, 0, len(emails))
	for _, em := range emails {
		if _, exists := e.egressUsers[em]; !exists {
			continue
		}
		ruleTags = append(ruleTags, egressUserRuleTag(em))
		outTags = append(outTags, egressUserOutboundTag(em))
		removed = append(removed, em)
	}
	if len(ruleTags) > 0 {
		if err := e.removeBatchedLocked(ctx, "rmrules", ruleTags); err != nil {
			return err
		}
	}
	if len(outTags) > 0 {
		if err := e.removeBatchedLocked(ctx, "rmo", outTags); err != nil {
			return err
		}
	}
	for _, em := range removed {
		delete(e.egressUsers, em)
	}
	return nil
}

func (e *Engine) cleanupStaleEgressLocked(ctx context.Context) {
	if rawRules, err := e.runAPI(ctx, "lsrules"); err == nil {
		if ruleTags, err := parseListRulesJSON(rawRules, egressTagPrefix); err == nil && len(ruleTags) > 0 {
			_ = e.removeBatchedLocked(ctx, "rmrules", ruleTags)
		}
	}
	if rawOuts, err := e.runAPI(ctx, "lso"); err == nil {
		if outTags, err := parseListOutboundsJSON(rawOuts, egressTagPrefix); err == nil && len(outTags) > 0 {
			_ = e.removeBatchedLocked(ctx, "rmo", outTags)
		}
	}
}

func (e *Engine) removeBatchedLocked(ctx context.Context, subcmd string, items []string) error {
	for start := 0; start < len(items); start += cliArgBatchSize {
		end := start + cliArgBatchSize
		if end > len(items) {
			end = len(items)
		}
		if _, err := e.runAPI(ctx, subcmd, items[start:end]...); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) runAPI(ctx context.Context, subcmd string, extraArgs ...string) ([]byte, error) {
	args := make([]string, 0, 3+len(extraArgs))
	args = append(args, "api", subcmd, "--server="+e.apiAddr)
	args = append(args, extraArgs...)
	stdout, _, err := e.runner.Run(ctx, e.bin, args...)
	return stdout, err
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
	log.Printf("started managed external xray via -exec-start (pid %d)", cmd.Process.Pid)
	return nil
}

func writeTempJSON(data []byte) (string, error) {
	f, err := os.CreateTemp("", "mini-agent-shell-xray-*.json")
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
func (e *Engine) ImportTrackerBaseline(b panelapi.TrackerBaseline) {
	pid, start := e.processIdentity()
	e.tracker.Restore(b, pid, start)
}
