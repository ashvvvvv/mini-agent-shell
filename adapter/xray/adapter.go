package xray

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const cliArgBatchSize = 100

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
// (`xray api lsi/inbounduser/adu/rmu/statsquery/ado/rmo/adrules/rmrules/lsrules/lso`)
// and optionally routes egress through the shell's local SOCKS5 control hub —
// including zero-patch native per-user SOCKS5 outbounds & routing rules when
// UserPassthrough is enabled.
type Engine struct {
	opts    core.AttachOptions
	bin     string
	apiAddr string
	hook    *core.TrafficHook
	runner  Runner
	tracker *MetricsTracker

	mu           sync.Mutex
	inbounds     map[string]inboundMeta
	inboundOrder []string
	liveUsers    map[string]map[string]liveInboundUser // tag -> initial live users before first sync
	synced       map[string]bool                       // tag -> whether initial full reconciliation completed
	egressUsers  map[string]struct{}                   // emails with dynamically injected per-user outbound+rule
	dollarUser   bool                                  // optional O(1) "$USER" mode for patched xray (XRAY_EGRESS_DOLLAR_USER=1)
	managedCmd   *exec.Cmd
}

var _ core.Engine = (*Engine)(nil)

func NewEngineWithRunner(opts core.AttachOptions, hook *core.TrafficHook, runner Runner) (*Engine, error) {
	if runner == nil {
		runner = execRunner{}
	}
	bin := strings.TrimSpace(opts.BinaryPath)
	if bin == "" {
		bin = "xray"
	}
	apiAddr := strings.TrimSpace(opts.APIAddr)
	return &Engine{
		opts:        opts,
		bin:         bin,
		apiAddr:     apiAddr,
		hook:        hook,
		runner:      runner,
		tracker:     NewMetricsTracker(),
		inbounds:    make(map[string]inboundMeta),
		liveUsers:   make(map[string]map[string]liveInboundUser),
		synced:      make(map[string]bool),
		egressUsers: make(map[string]struct{}),
		dollarUser:  strings.TrimSpace(os.Getenv("XRAY_EGRESS_DOLLAR_USER")) == "1",
	}, nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	ctx := context.Background()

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
	//    launch via -exec-start if configured.
	lsiOut, lsiErr := e.runAPI(ctx, "lsi")
	if lsiErr != nil && strings.TrimSpace(e.opts.ExecStart) != "" {
		if err := e.launchExecStart(); err != nil {
			return fmt.Errorf("launch xray via -exec-start: %w", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			lsiOut, lsiErr = e.runAPI(ctx, "lsi")
			if lsiErr == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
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
			byTag[tag] = m
		}
	}

	e.inbounds = byTag
	e.inboundOrder = order

	// 4. Clean up any stale mini-agent-shell-* routing rules & outbounds left
	//    over from a previous shell run, then hot-inject shared egress if needed.
	if e.opts.EgressProxy != nil {
		e.cleanupStaleEgressLocked(ctx)
		if !e.opts.EgressProxy.UserPassthrough || e.dollarUser {
			authUser := e.opts.EgressProxy.Username
			if e.opts.EgressProxy.UserPassthrough && e.dollarUser {
				authUser = "$USER"
			}
			if err := e.injectSharedEgressLocked(ctx, authUser); err != nil {
				return fmt.Errorf("inject xray egress proxy: %w", err)
			}
		}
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
	hasEgress := e.opts.EgressProxy != nil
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

func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	ctx := context.Background()
	perUserEgress := e.isNativePerUserEgress()

	for _, tag := range e.inboundOrder {
		meta := e.inbounds[tag]
		next := usersByInbound[tag]
		old := oldByInbound[tag]
		if old == nil {
			old = map[int]panelapi.User{}
		}

		var toRemoveEmails []string
		var toAddUsers []panelapi.User
		var egressAddUsers []panelapi.User
		var egressRemoveEmails []string

		if !e.synced[tag] {
			// Initial full reconciliation against live xray inbound users.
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

			live := e.liveUsers[tag]
			for existingEmail := range live {
				if _, keep := desiredByEmail[existingEmail]; !keep {
					toRemoveEmails = append(toRemoveEmails, existingEmail)
				}
			}

			flowMismatchCount := 0
			for _, em := range desiredOrder {
				u := desiredByEmail[em]
				existing, exists := live[em]
				if !exists {
					toAddUsers = append(toAddUsers, u)
				} else if meta.Protocol == "vless" && existing.HasAccount && existing.Flow != meta.Flow {
					// Reconcile existing live VLESS user whose active flow differs from
					// the desired inbound flow (e.g. healing a prior flow="" sync).
					toRemoveEmails = append(toRemoveEmails, em)
					toAddUsers = append(toAddUsers, u)
					flowMismatchCount++
				}
				if perUserEgress {
					if _, hasRule := e.egressUsers[em]; !hasRule {
						egressAddUsers = append(egressAddUsers, u)
					}
				}
			}
			sort.Strings(toRemoveEmails)
			if flowMismatchCount > 0 {
				log.Printf("xray inbound %q: reconciling %d existing user(s) to flow=%q", tag, flowMismatchCount, meta.Flow)
			}
		} else {
			removed, added := core.UserChanges(old, next)
			if len(removed) == 0 && len(added) == 0 {
				continue
			}
			for _, u := range removed {
				if em := e.userEmailLocked(tag, u); em != "" {
					toRemoveEmails = append(toRemoveEmails, em)
					if perUserEgress {
						egressRemoveEmails = append(egressRemoveEmails, em)
					}
				}
			}
			toAddUsers = added
			if perUserEgress {
				egressAddUsers = added
			}
		}

		// 1. Remove revoked users first (rmu -> rmrules -> rmo) so no new
		//    sessions are accepted and routing/outbound tables stay clean.
		if len(toRemoveEmails) > 0 {
			if err := e.removeInboundUsersLocked(ctx, tag, toRemoveEmails); err != nil {
				return fmt.Errorf("xray remove users from %q: %w", tag, err)
			}
		}
		if len(egressRemoveEmails) > 0 {
			if err := e.removePerUserEgressLocked(ctx, egressRemoveEmails); err != nil {
				return fmt.Errorf("xray remove per-user egress for %q: %w", tag, err)
			}
		}

		// 2. For native per-user passthrough, add outbounds + routing rules
		//    BEFORE adding inbound users (ado -> adrules -> adu) so new users
		//    never slip past the shell egress hub.
		if len(egressAddUsers) > 0 {
			if err := e.addPerUserEgressLocked(ctx, tag, egressAddUsers); err != nil {
				return fmt.Errorf("xray add per-user egress for %q: %w", tag, err)
			}
		}

		if len(toAddUsers) > 0 {
			if err := e.addInboundUsersLocked(ctx, meta, toAddUsers); err != nil {
				return fmt.Errorf("xray add users to %q: %w", tag, err)
			}
		}

		e.synced[tag] = true
		delete(e.liveUsers, tag)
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
	for _, em := range emails {
		if _, exists := e.egressUsers[em]; !exists {
			continue
		}
		ruleTags = append(ruleTags, egressUserRuleTag(em))
		outTags = append(outTags, egressUserOutboundTag(em))
		delete(e.egressUsers, em)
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
