package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mini-agent-shell/adapter/hysteria"
	"mini-agent-shell/core"
	"mini-agent-shell/egress"
	"mini-agent-shell/panelapi"
)

type v2Options struct {
	managedPID                                                     int
	enabled, attach, retry                                         bool
	uid, url, token, bootstrap, dir, file, envFile, cert, key, api string
	every, poll, retention                                         time.Duration
	driver                                                         core.Driver
	opts                                                           core.AttachOptions
	egress                                                         egress.Options
}
type v2Runtime struct {
	cfg                  v2Options
	client               *panelapi.ControlPlaneClient
	slots                *panelapi.TopologySlotStore
	box                  *panelapi.Outbox
	active               panelapi.SyncResponse
	engine               core.Engine
	proxy                *egress.Server
	companions           []*companion
	users                *core.UserManager
	hook                 *core.TrafficHook
	reseed               bool
	transition           bool
	etag                 string
	issued               int64
	syncEvery, pushEvery time.Duration
}

func newV2(ctx context.Context, c v2Options) (*v2Runtime, error) {
	if c.uid == "" || c.url == "" {
		return nil, fmt.Errorf("-panel-v2 requires -agent-uid and -panel-url")
	}
	if c.dir == "" {
		c.dir = "."
	}
	if c.file == "" {
		c.file = filepath.Join(c.dir, "outbox.json")
	}
	if c.envFile == "" {
		c.envFile = filepath.Join(c.dir, "agent.env")
	}
	if c.every <= 0 {
		c.every = time.Minute
	}
	if c.poll <= 0 {
		c.poll = 10 * time.Second
	}
	if c.retention <= 0 {
		c.retention = panelapi.DefaultRingRetention
	}
	if !c.attach && c.opts.ConfigPath == "" {
		c.opts.ConfigPath = filepath.Join(c.dir, "config.generated.json")
	}
	// Generated configurations need a process that actually consumes the file.
	// Mita uses replace config on its daemon. SSH binds in this process.
	if !c.attach && !c.opts.HasStartCommand() {
		switch c.driver.Name() {
		case "xray", "singbox", "hysteria":
			subcommand := "run"
			if c.driver.Name() == "hysteria" {
				subcommand = "server"
			}
			if c.opts.BinaryPath == "" {
				c.opts.BinaryPath = c.driver.Name()
				if c.driver.Name() == "singbox" {
					c.opts.BinaryPath = "sing-box"
				}
			}
			c.opts.ManagedArgs = []string{subcommand, "-c", c.opts.ConfigPath}
		}
	}
	if c.bootstrap == "" {
		c.bootstrap = os.Getenv("BOOTSTRAP_TOKEN")
	}
	if c.token == "" {
		c.token = os.Getenv("PANEL_TOKEN")
	}
	if c.token == "" {
		data, err := os.ReadFile(c.envFile)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PANEL_TOKEN="); ok {
				c.token = strings.Trim(v, "\"'")
			}
		}
	}
	cli := panelapi.NewControlPlaneClient(c.url, c.token, c.uid)
	cli.HTTP.UserAgent = "mini-agent-shell/2"
	var bootstrapGen string
	if c.token == "" {
		if c.bootstrap == "" {
			return nil, fmt.Errorf("missing panel token or bootstrap token")
		}
		b, err := cli.Bootstrap(ctx, panelapi.BootstrapRequest{AgentUID: c.uid, AgentType: "mini-agent-shell", BootstrapToken: c.bootstrap})
		if err != nil {
			return nil, err
		}
		if err = panelapi.WriteEnvTokenFile(c.envFile, b.Token); err != nil {
			return nil, err
		}
		cli.Token = b.Token
		bootstrapGen = b.PanelGeneration
	}
	c.token = ""
	c.bootstrap = ""
	box, err := panelapi.OpenOutbox(c.file, c.uid)
	if err != nil {
		return nil, err
	}
	if bootstrapGen != "" && box.State.PanelGeneration == "" {
		if err = box.SetPanelGeneration(bootstrapGen); err != nil {
			return nil, err
		}
	}
	box.Retention = c.retention
	r := &v2Runtime{cfg: c, client: cli, slots: panelapi.NewTopologySlotStore(c.dir), box: box, syncEvery: c.every, pushEvery: c.every}
	if err = os.MkdirAll(c.dir, 0700); err != nil {
		return nil, err
	}
	if c.retry {
		if err = r.slots.ClearFailureLock(); err != nil {
			return nil, err
		}
	}
	box.OnConflictReset = r.resetSource
	r.users = core.NewUserManagerWithOptions(0, c.driver.Capabilities().UserRateLimit)
	r.hook = core.NewTrafficHook(r.users)
	return r, nil
}
func (r *v2Runtime) render(ctx context.Context, v panelapi.SyncResponse, plan *routingPlan) ([]byte, error) {
	if v.Agent.AgentUID != r.cfg.uid || v.TopologyDigest == "" || v.TopologyRev < 1 {
		return nil, fmt.Errorf("invalid topology identity")
	}
	t, configs, err := v.ToTopologyAndNodeConfigs()
	if err != nil {
		return nil, err
	}
	if len(t.Nodes) == 0 {
		return nil, nil
	}
	c := r.cfg
	name := c.driver.Name()
	for i := range t.Nodes {
		t.Nodes[i].Outbound = panelapi.OutboundSpec{Type: "direct"}
	}
	if err = validateChains(c, v); err != nil {
		return nil, err
	}
	if err = core.ValidateTopologyCapabilities(t, c.driver.Capabilities()); err != nil {
		return nil, err
	}
	if (name == "mita" || name == "hysteria") && len(t.Nodes) != 1 {
		return nil, fmt.Errorf("adapter requires one inbound")
	}
	if name == "ssh" && c.attach {
		return nil, fmt.Errorf("native ssh requires generated config")
	}
	ir, err := core.BuildTopologyConfigIR(t, configs, c.opts.ConfigPath, c.cert, c.key)
	if err != nil {
		return nil, err
	}
	if err = plan.prepare(v); err != nil {
		return nil, err
	}
	// Dynamic egress rules must precede all forwarding rules in the core.
	if (name == "xray" || name == "singbox") && useProxy(c, v) {
		ir.Routes = nil
	}
	ir.APIAddr = c.opts.APIAddr
	data, err := c.driver.MarshalConfig(ir)
	if err != nil {
		return nil, err
	}
	if name == "singbox" {
		err = checkSingbox(ctx, cmp.Or(c.opts.BinaryPath, "sing-box"), c.dir, data)
	}
	return data, err
}
func dynamicUsers(c v2Options) bool {
	name := c.driver.Name()
	return name == "xray" || name == "singbox" || name == "mita" && c.egress.AllowDynamicUsers
}
func validateChains(c v2Options, v panelapi.SyncResponse) error {
	if c.driver.Name() != "ssh" && !dynamicUsers(c) {
		for _, n := range v.Nodes {
			if len(n.ChainLinks) != 0 {
				return fmt.Errorf("%s chain_links require dynamic egress user passthrough", c.driver.Name())
			}
		}
	}
	return nil
}
func useProxy(c v2Options, v panelapi.SyncResponse) bool {
	if c.driver.Name() == "ssh" {
		return false
	}
	if c.driver.Name() == "hysteria" && c.attach && c.egress.ListenAddr == "" && v.Agent.NodeRateMbps == 0 {
		for _, n := range v.Nodes {
			if n.OutboundRef != "direct" || len(n.ChainLinks) != 0 || n.RelayUUID != "" {
				return true
			}
		}
		return false
	}
	return true
}

func (r *v2Runtime) start(ctx context.Context, v panelapi.SyncResponse) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var plan routingPlan
	data, err := r.render(ctx, v, &plan)
	if err != nil {
		return err
	}
	c := r.cfg
	opts := c.opts
	opts.StartupContext = ctx
	if len(v.Nodes) == 0 {
		r.active = v
		r.intervals(v)
		return nil
	}
	if !c.attach {
		if err = os.MkdirAll(filepath.Dir(opts.ConfigPath), 0700); err != nil {
			return err
		}
		if err = core.WriteFileWithMeta(opts.ConfigPath, ".agent-*.json", data, nil); err != nil {
			return err
		}
	}
	defer func() {
		if err != nil {
			r.closeData()
		}
	}()
	// Resolve the attached frontend before its namesake companion appears.
	if c.attach && c.driver.Name() == "singbox" && len(plan.children) > 0 {
		c.managedPID, _ = core.ExternalProcessIdentity(0, cmp.Or(opts.BinaryPath, "sing-box"))
	}
	for _, child := range plan.children {
		if err = child.start(ctx, c.dir); err != nil {
			return err
		}
		r.companions = append(r.companions, child)
	}
	if len(v.Nodes) == 1 {
		opts.InboundTag = v.Nodes[0].InboundTag()
	}
	opts.InboundFlows = map[string]core.FlowOverride{}
	for _, n := range v.Nodes {
		if n.VLESS != nil {
			opts.InboundFlows[n.InboundTag()] = core.FlowOverride{Flow: n.VLESS.Flow, Set: true}
		}
	}
	if useProxy(c, v) {
		eg := c.egress
		eg.InboundTag = opts.InboundTag
		eg.AllowDynamicUsers = dynamicUsers(c)
		eg.AccountDynamicUsers = eg.AllowDynamicUsers
		if c.attach && c.driver.Name() == "hysteria" && !opts.HasStartCommand() && opts.ConfigPath != "" {
			eg.ListenAddr, eg.Username, eg.Password, err = hysteria.AttachedEgress(opts.ConfigPath, eg.ListenAddr)
			if err != nil {
				return err
			}
		}
		r.proxy, err = egress.StartServer(eg, r.hook)
		if err != nil {
			return err
		}
		if err = r.proxy.SetUpstreams(plan.routes, plan.defaults); err != nil {
			return err
		}
		opts.EgressProxy = r.proxy.Endpoint()
	} else if c.driver.Name() == "ssh" {
		opts.Upstreams = plan.routes
	}
	r.engine, err = c.driver.NewEngine(opts, r.hook)
	if err != nil {
		return err
	}
	if err = r.engine.Start(); err != nil {
		return err
	}
	tags := r.engine.InboundTags()
	if len(tags) != len(v.Nodes) {
		return fmt.Errorf("incomplete inbound set")
	}
	for _, n := range v.Nodes {
		if !slices.Contains(tags, n.InboundTag()) {
			return fmt.Errorf("inbound missing at startup")
		}
	}
	if b, ok := r.box.State.TrackerBaselines[c.driver.Name()]; ok {
		if p, ok := r.engine.(core.BaselineProvider); ok {
			p.ImportTrackerBaseline(b)
		}
	}
	users, err := v.ResolveUsersByInbound()
	if err != nil {
		return err
	}
	r.users.SetNodeRate(v.Agent.NodeRateMbps)
	// Make identities available to the initial pre-restart poll in attach mode.
	if err = r.users.ApplyEngineByInbound(nil, users); err != nil {
		return err
	}
	if err = r.users.ApplyEngineByInboundContext(ctx, r.engine, users); err != nil {
		return err
	}
	if c.driver.Name() != "ssh" {
		if p, ok := r.engine.(interface{ ManagedPID() int }); ok && len(opts.ManagedArgs) > 0 {
			c.managedPID = p.ManagedPID()
			if c.managedPID <= 0 {
				return fmt.Errorf("missing managed core process")
			}
		}
	}
	if err = probeListeners(ctx, c, v, r.companions...); err != nil {
		return err
	}
	if err = r.engine.PollStats(ctx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	r.active = v
	r.intervals(v)
	return nil
}
func (r *v2Runtime) closeData() {
	if r.proxy != nil {
		_ = r.proxy.Close()
		r.proxy = nil
	}
	if r.engine != nil {
		_ = r.engine.Close()
		r.engine = nil
	}
	for _, child := range r.companions {
		child.close()
	}
	r.companions = nil
}
func (r *v2Runtime) boot(ctx context.Context) error {
	v, err := r.slots.Candidate()
	applyCandidateUsers := err == nil && v.Agent.AgentUID == r.cfg.uid && v.Validate() == nil
	if !os.IsNotExist(err) {
		if err == nil {
			err = r.start(ctx, v)
		}
		if err == nil {
			return r.slots.PromoteCandidate()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("candidate rev=%d failed health check", v.TopologyRev)
		// Failed resource probes may have populated provisional users and counters.
		r.users = core.NewUserManagerWithOptions(0, r.cfg.driver.Capabilities().UserRateLimit)
		r.hook = core.NewTrafficHook(r.users)
		if err = r.slots.RejectCandidate(safeFailure(err)); err != nil {
			return err
		}
	}
	good, err := r.slots.LastGood()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	// Enforce the most recent known revocations before admitting fallback users,
	// including when the panel is unreachable immediately after a restart.
	if applyCandidateUsers {
		if next, changed := mergeHot(good, v); changed {
			// A static single-inbound fallback must still accept revocations.
			if validateChains(r.cfg, next) != nil {
				next.Nodes[0].ChainLinks = nil
			}
			if err = r.slots.SaveHot(next); err != nil {
				return err
			}
			good = next
		}
	}
	return r.start(ctx, good)
}
func safeFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "health probe timed out"
	case errors.Is(err, syscall.EADDRINUSE):
		return "listener address already in use"
	default:
		return "configuration, startup or health probe failed"
	}
}
func (r *v2Runtime) intervals(v panelapi.SyncResponse) {
	if v.SyncInterval > 0 {
		r.syncEvery = time.Duration(v.SyncInterval) * time.Second
	}
	if v.PushInterval > 0 {
		r.pushEvery = time.Duration(v.PushInterval) * time.Second
	}
}

// applyHot maps by stable node identity even while a failed revision is locked.
// A detached node receives an explicit empty membership on the fallback engine.
func (r *v2Runtime) applyHot(ctx context.Context, v panelapi.SyncResponse) error {
	r.intervals(v)
	if r.active.Agent.NodeRateMbps != v.Agent.NodeRateMbps {
		r.users.SetNodeRate(v.Agent.NodeRateMbps)
	}
	if r.active.TopologyRev == 0 {
		return nil
	}
	next, changed := mergeHot(r.active, v)
	if !changed {
		return nil
	}
	if err := validateChains(r.cfg, next); err != nil {
		if r.active.TopologyRev == v.TopologyRev && r.active.TopologyDigest == v.TopologyDigest {
			return err
		}
		next.Nodes[0].ChainLinks = nil
	}
	users, err := next.ResolveUsersByInbound()
	if err != nil {
		return err
	}
	if err = r.users.ApplyEngineByInboundContext(ctx, r.engine, users); err != nil {
		return err
	}
	if err = r.slots.SaveHot(next); err != nil {
		return err
	}
	r.active = next
	return nil
}

func mergeHot(old, v panelapi.SyncResponse) (panelapi.SyncResponse, bool) {
	next := old
	next.Nodes = slices.Clone(old.Nodes)
	next.Agent.NodeRateMbps = v.Agent.NodeRateMbps
	next.UsersRev = v.UsersRev
	next.SyncInterval = v.SyncInterval
	next.PushInterval = v.PushInterval
	next.Users = v.Users
	byKey := make(map[string]panelapi.SyncNode, len(v.Nodes))
	for _, n := range v.Nodes {
		byKey[n.Key()] = n
	}
	changed := !slices.Equal(old.Users, next.Users) || next.UsersRev != old.UsersRev || next.Agent.NodeRateMbps != old.Agent.NodeRateMbps || next.SyncInterval != old.SyncInterval || next.PushInterval != old.PushInterval
	for i, n := range old.Nodes {
		incoming := byKey[n.Key()]
		links := incoming.ChainLinks
		if old.TopologyRev != v.TopologyRev || old.TopologyDigest != v.TopologyDigest {
			links = slices.DeleteFunc(slices.Clone(links), func(link panelapi.ChainLink) bool {
				return link.OutboundRef != n.OutboundRef && !slices.Contains(n.ExtraOutbounds, link.OutboundRef)
			})
		}
		if !slices.Equal(incoming.UserIDs, n.UserIDs) || !slices.Equal(links, n.ChainLinks) {
			changed = true
		}
		next.Nodes[i].UserIDs, next.Nodes[i].ChainLinks = incoming.UserIDs, links
	}
	return next, changed
}

func (r *v2Runtime) request() (panelapi.SyncRequest, error) {
	s := r.box.State
	caps, _ := json.Marshal(r.cfg.driver.Capabilities())
	q := panelapi.SyncRequest{ETag: r.etag, AgentRev: s.AckedTopologyRev, AgentCore: r.cfg.driver.Name(), AgentCaps: string(caps), LedgerEpoch: s.Epoch, LedgerAckedSeq: s.LastAckedSeq, LedgerPayloadHash: s.LastAckedHash, LedgerSealedSummary: r.box.SealedSummary()}
	if f, err := r.slots.Failure(); err != nil {
		return q, err
	} else if f != nil {
		q.AgentFailedRev = f.TopologyRev
		q.AgentFailedDigest = f.TopologyDigest
		if ok, _ := r.slots.ShouldAttemptTopology(f.TopologyRev, f.TopologyDigest, time.Now()); ok {
			q.ETag = ""
		}
	}
	if src, ok := r.engine.(interface{ SSHPublicKeys() []string }); ok {
		q.AgentSSHPubKeys = strings.Join(src.SSHPublicKeys(), ",")
	}
	return q, nil
}
func (r *v2Runtime) activeKeys() map[string]struct{} {
	keys := make(map[string]struct{}, len(r.active.Nodes))
	for _, n := range r.active.Nodes {
		keys[n.Key()] = struct{}{}
	}
	return keys
}
func (r *v2Runtime) sync(ctx context.Context, push bool) (restart bool, err error) {
	q, err := r.request()
	if err != nil {
		return false, err
	}
	res, err := r.client.Sync(ctx, q)
	if err != nil {
		if push && r.box.State.PanelGeneration != "" && ctx.Err() == nil {
			if pushErr := r.box.FlushAndReconcile(ctx, r.client, panelapi.SyncMeta{}); pushErr != nil {
				err = errors.Join(err, pushErr)
			}
		}
		return false, err
	}
	keys := r.activeKeys()
	handoff := r.box.HasForeignOrOldHandoffItems(keys, r.active.TopologyRev)
	push = push || handoff || r.active.TopologyRev > r.box.State.AckedTopologyRev
	ledgerErr := r.box.Reconcile(ctx, r.client, res.Meta, push)
	if !res.NotModified {
		v := res.Body
		if v.Agent.AgentUID != r.cfg.uid || v.TopologyDigest == "" || v.TopologyRev < 1 {
			return false, fmt.Errorf("unexpected sync identity")
		}
		same := v.TopologyRev == r.active.TopologyRev && v.TopologyDigest == r.active.TopologyDigest
		allowed, _ := r.slots.ShouldAttemptTopology(v.TopologyRev, v.TopologyDigest, time.Now())
		// Preserve the previous slot throughout a normal candidate transition.
		if same || !allowed {
			if err = r.applyHot(ctx, v); err != nil {
				return false, err
			}
		}
		r.issued = v.TopologyRev
		r.etag = res.Meta.ETag
		if !same {
			r.issued = 0
			if !allowed {
				return false, ledgerErr
			}
			check, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, err = r.render(check, v, &routingPlan{})
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				if hotErr := r.applyHot(ctx, v); hotErr != nil {
					return false, hotErr
				}
				if e := r.slots.RecordFailure(v, safeFailure(err)); e != nil {
					return false, e
				}
				return false, fmt.Errorf("rejected invalid topology rev=%d", v.TopologyRev)
			}
			if err = r.slots.WriteCandidate(v); err != nil {
				r.etag = ""
				return false, err
			}
			r.transition = true
			return true, ledgerErr
		}
	} else if q.ETag == "" {
		return false, fmt.Errorf("unexpected unconditional 304")
	}
	// After a handoff, require a fresh watermark. Ordinary current-revision
	// traffic may continue without starving a topology acknowledgement.
	if ledgerErr != nil || handoff || r.reseed {
		return false, ledgerErr
	}
	return false, r.box.AdvanceRevision(keys, r.active.TopologyRev, r.issued)
}
func (r *v2Runtime) resetSource() {
	// Do not enter the new history until a fresh sample has established the baseline.
	if r.engine != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.engine.PollStats(ctx); err != nil {
			r.reseed = true
			log.Print("conflict baseline sample failed, awaiting a fresh sample")
		}
	}
	r.hook.CommitSnapshot(r.hook.SnapshotDelta())
}
func (r *v2Runtime) sample(ctx context.Context, final bool) error {
	if r.engine == nil {
		return nil
	}
	var pollErr error
	if r.cfg.driver.Name() != "ssh" {
		sampleCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		pollErr = r.engine.PollStats(sampleCtx)
		cancel()
	}
	var at time.Time
	if pollErr == nil {
		at = time.Now()
	}
	snapshot := r.hook.SnapshotDelta()
	if r.reseed {
		r.hook.CommitSnapshot(snapshot)
		snapshot = nil
		if pollErr == nil {
			r.reseed = false
		}
	}
	pending := panelapi.PendingTraffic{}
	tags := make(map[string]panelapi.SyncNode, len(r.active.Nodes))
	for _, n := range r.active.Nodes {
		tags[n.InboundTag()] = n
	}
	for tag, items := range snapshot {
		inbound, suffix, tagged := strings.Cut(tag, "@")
		n, ok := tags[inbound]
		if !ok {
			return fmt.Errorf("unmapped traffic inbound %q", tag)
		}
		key := n.Key()
		if tagged {
			key += "@" + suffix
		} else if n.OutboundRef != "direct" && !dynamicUsers(r.cfg) && r.cfg.driver.Name() != "ssh" {
			// Static frontends report untagged cumulative counters. For dynamic
			// sessions the absence of a suffix already means a free route.
			key = core.TrafficTag(key, r.active.Outbounds[n.OutboundRef].ID)
		}
		dst := pending[key]
		if dst == nil {
			dst = make(map[int][2]int64, len(items))
		}
		for raw, v := range items {
			identity := r.users.Resolve(raw)
			if identity == "__relay__" {
				continue
			}
			id, err := strconv.Atoi(identity)
			if err != nil || id <= 0 {
				return fmt.Errorf("unmapped traffic identity on %q", tag)
			}
			cur := dst[id]
			dst[id] = [2]int64{cur[0] + v[0], cur[1] + v[1]}
		}
		pending[key] = dst
	}
	var baselines map[string]panelapi.TrackerBaseline
	if p, ok := r.engine.(core.BaselineProvider); ok && !r.reseed {
		if b, ok := p.ExportTrackerBaseline(); ok {
			baselines = map[string]panelapi.TrackerBaseline{r.cfg.driver.Name(): b}
		} else if pollErr != nil {
			baselines = r.box.State.TrackerBaselines
		}
	}
	if err := r.box.Checkpoint(r.active.TopologyRev, pending, baselines, at, (final || r.box.State.FinalSampleFailed) && pollErr != nil); err != nil {
		return err
	}
	r.hook.CommitSnapshot(snapshot)
	r.hook.RemoveAbsent(r.users.ActiveIDs())
	if pollErr != nil {
		log.Printf("stats poll failed (final=%t)", final)
	}
	return nil
}

// An attached daemon survives the shell. Withdraw its users at handoff while
// retaining the old credentials locally to resolve the final cumulative sample.
func (r *v2Runtime) drainExternal(ctx context.Context) error {
	if !r.transition || r.engine == nil || r.cfg.driver.Name() == "ssh" {
		return nil
	}
	if child, ok := r.engine.(interface{ ManagedPID() int }); ok && child.ManagedPID() > 0 {
		return nil
	}
	if err := r.sample(ctx, false); err != nil {
		return err
	}
	empty := make(map[string][]panelapi.User, len(r.active.Nodes))
	old := make(map[string]map[int]panelapi.User, len(r.active.Nodes))
	for _, n := range r.active.Nodes {
		tag := n.InboundTag()
		empty[tag] = []panelapi.User{}
		old[tag] = r.users.InboundSnapshot(tag)
	}
	if engine, ok := r.engine.(core.ContextUserApplier); ok {
		return engine.ApplyUsersByInboundContext(ctx, empty, old)
	}
	return r.engine.ApplyUsersByInbound(empty, old)
}

func (r *v2Runtime) shutdown() error {
	drainCtx, stopDrain := context.WithTimeout(context.Background(), 10*time.Second)
	drainErr := r.drainExternal(drainCtx)
	stopDrain()
	if drainErr != nil {
		// Fail closed if an attached process could still admit traffic on the
		// outgoing topology. The supervisor can then restart the previous slot.
		if err := r.slots.RejectCandidate("failed to drain external users"); err != nil {
			drainErr = errors.Join(drainErr, err)
		}
	}
	if r.engine != nil && r.cfg.driver.Name() == "ssh" {
		if err := r.engine.Close(); err != nil {
			log.Print(err)
		}
	}
	if r.proxy != nil {
		r.proxy.Drain()
	}
	err := r.sample(context.Background(), true)
	if err == nil {
		err = r.box.Freeze()
	}
	if r.cfg.driver.Name() == "ssh" {
		r.engine = nil
	}
	r.closeData()
	if err != nil {
		return err
	}
	s := r.box.State
	age := int64(-1)
	if !s.LastSuccessfulSampleAt.IsZero() {
		age = int64(time.Since(s.LastSuccessfulSampleAt).Seconds())
	}
	log.Printf("target_poll_interval=%s last_successful_sample_at=%s last_durable_checkpoint_at=%s sample_age_seconds=%d final_sample_failed=%t unrecoverable_sample_window=unknown", r.cfg.poll, s.LastSuccessfulSampleAt, s.LastDurableCheckpointAt, age, s.FinalSampleFailed)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err = r.box.FinalFlush(ctx, r.client); err != nil {
		log.Print("final flush deferred with durable traffic retained")
	}
	return drainErr
}
func runV2(ctx context.Context, c v2Options) (int, error) {
	r, err := newV2(ctx, c)
	if err != nil {
		return 1, err
	}
	if err = r.boot(ctx); err != nil {
		r.closeData()
		return 1, err
	}
	if r.cfg.api != "" {
		statsCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			if err := serveStats(statsCtx, r.cfg.api, r.hook, nil); err != nil {
				log.Print(err)
			}
		}()
	}
	now := time.Now()
	pollAt, syncAt, pushAt, compactAt := now, now, now, now
	timer := time.NewTimer(0)
	defer timer.Stop()
	restart := false
	for ctx.Err() == nil && !restart {
		select {
		case <-ctx.Done():
			continue
		case now = <-timer.C:
		}
		duePush := !now.Before(pushAt)
		dueSync := !now.Before(syncAt)
		if (!now.Before(pollAt) || duePush) && r.engine != nil {
			if err = r.sample(ctx, false); err != nil {
				log.Printf("checkpoint failed: %v", err)
			}
			pollAt = time.Now().Add(r.cfg.poll)
		}
		prevPush := r.pushEvery
		if dueSync {
			restart, err = r.sync(ctx, duePush)
			if err != nil && ctx.Err() == nil {
				log.Printf("V2 sync: %v", err)
			}
			syncAt = time.Now().Add(panelapi.JitterDuration(r.syncEvery))
		} else if duePush {
			if err = r.box.FlushAndReconcile(ctx, r.client, panelapi.SyncMeta{}); err != nil {
				log.Printf("V2 push deferred: %v", err)
			}
		}
		if duePush || r.pushEvery != prevPush {
			pushAt = time.Now().Add(r.pushEvery)
		}
		if !now.Before(compactAt) {
			if err = r.box.Compact(now); err != nil {
				log.Print(err)
			}
			compactAt = time.Now().Add(min(time.Hour, r.cfg.retention))
		}
		next := syncAt
		if r.engine != nil {
			next = pollAt
		}
		for _, d := range []time.Time{pushAt, syncAt, compactAt} {
			if d.Before(next) {
				next = d
			}
		}
		timer.Reset(time.Until(next))
	}
	if err = r.shutdown(); err != nil {
		return 1, err
	}
	if restart || errors.Is(context.Cause(ctx), errReload) {
		return 75, nil
	}
	return 0, nil
}
