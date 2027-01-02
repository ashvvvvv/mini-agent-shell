package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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
type renderedGroup struct {
	driver     core.Driver
	nodes      []panelapi.SyncNode
	configPath string
	data       []byte
}

type engineSlot struct {
	driver         core.Driver
	nodes          []panelapi.SyncNode
	engine         core.Engine
	proxy          *egress.Server
	binaryPath     string
	managedPID     int
	hasManagedArgs bool
	routeChains    bool
	wiredRefs      map[string]bool
}

type multiEngine []engineSlot

func (m multiEngine) Start() error { return nil }
func (m multiEngine) Close() error {
	var err error
	for _, s := range m {
		if s.engine != nil {
			err = errors.Join(err, s.engine.Close())
		}
	}
	return err
}
func (m multiEngine) InboundTags() []string {
	var tags []string
	for _, s := range m {
		if s.engine != nil {
			tags = append(tags, s.engine.InboundTags()...)
		}
	}
	return tags
}
func (m multiEngine) ApplyUsersByInbound(next map[string][]panelapi.User, old map[string]map[int]panelapi.User) error {
	return m.ApplyUsersByInboundContext(context.Background(), next, old)
}
func (m multiEngine) ApplyUsersByInboundContext(ctx context.Context, next map[string][]panelapi.User, old map[string]map[int]panelapi.User) error {
	for _, s := range m {
		if s.engine == nil {
			continue
		}
		var err error
		if a, ok := s.engine.(core.ContextUserApplier); ok {
			err = a.ApplyUsersByInboundContext(ctx, next, old)
		} else {
			err = s.engine.ApplyUsersByInbound(next, old)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func (m multiEngine) PollStats(ctx context.Context) error {
	var err error
	for _, s := range m {
		if s.engine != nil && s.driver.Name() != "ssh" {
			err = errors.Join(err, s.engine.PollStats(ctx))
		}
	}
	return err
}

var stopManagedMitaFn = func(ctx context.Context, bin string) {
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = exec.CommandContext(cmdCtx, bin, "stop").Run()
	_ = exec.CommandContext(cmdCtx, "systemctl", "stop", "mita.service").Run()
}

type v2Runtime struct {
	cfg                  v2Options
	runCtx               context.Context
	client               *panelapi.ControlPlaneClient
	slots                *panelapi.TopologySlotStore
	box                  *panelapi.Outbox
	active               panelapi.SyncResponse
	engine               core.Engine
	proxy                *egress.Server
	engines              []engineSlot
	companions           []*companion
	companionDied        chan string
	stopCompanionMon     chan struct{}
	prefetchMu           sync.Mutex
	prefetchRunning      bool
	prefetchCancel       context.CancelFunc
	prefetchNextTry      time.Time
	prefetchReady        chan struct{}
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
	r := &v2Runtime{
		cfg:           c,
		runCtx:        ctx,
		client:        cli,
		slots:         panelapi.NewTopologySlotStore(c.dir),
		box:           box,
		companionDied: make(chan string, 4),
		prefetchReady: make(chan struct{}, 1),
		syncEvery:     c.every,
		pushEvery:     c.every,
	}
	if err = os.MkdirAll(c.dir, 0700); err != nil {
		return nil, err
	}
	if c.retry {
		if err = r.slots.ClearFailureLock(); err != nil {
			return nil, err
		}
	}
	box.OnConflictReset = r.resetSource
	r.users = core.NewUserManagerWithOptions(0, !c.attach || c.driver.Capabilities().UserRateLimit)
	r.hook = core.NewTrafficHook(r.users)
	return r, nil
}

func normalizeDriverName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return ""
	case "sing-box":
		return "singbox"
	case "hy2", "hysteria2":
		return "hysteria"
	case "mieru":
		return "mita"
	case "ssh-tunnel":
		return "ssh"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func resolveNodeDriver(c v2Options, n panelapi.SyncNode) (core.Driver, error) {
	explicit := normalizeDriverName(n.Core)
	if c.attach {
		if explicit != "" && explicit != c.driver.Name() {
			return nil, fmt.Errorf("attached %s runtime cannot run node %s on %s", c.driver.Name(), n.Key(), explicit)
		}
		return c.driver, nil
	}
	if explicit != "" {
		if explicit == c.driver.Name() {
			return c.driver, nil
		}
		return core.GetDriver(explicit)
	}
	def := c.driver.Name()
	target := def
	switch strings.ToLower(strings.TrimSpace(n.NodeType)) {
	case "mieru":
		target = "mita"
	case "ssh", "ssh-tunnel":
		target = "ssh"
	case "anytls":
		target = "singbox"
	case "hysteria", "hysteria2", "hy2":
		if def == "singbox" {
			target = "singbox"
		} else {
			target = "hysteria"
		}
	case "vless":
		if def == "singbox" && (n.VLESS == nil || n.VLESS.Decryption == "" || n.VLESS.Decryption == "none") {
			target = "singbox"
		} else {
			target = "xray"
		}
	}
	if target == def {
		return c.driver, nil
	}
	return core.GetDriver(target)
}

func (r *v2Runtime) render(ctx context.Context, v panelapi.SyncResponse, plan *routingPlan) ([]byte, error) {
	groups, err := r.renderGroups(ctx, v, plan)
	if err != nil || len(groups) == 0 {
		return nil, err
	}
	return groups[0].data, nil
}

func (r *v2Runtime) renderGroups(ctx context.Context, v panelapi.SyncResponse, plan *routingPlan) ([]renderedGroup, error) {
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
	if err = validateChains(c, v); err != nil {
		return nil, err
	}
	if err = plan.prepare(v); err != nil {
		return nil, err
	}
	type bucket struct {
		driver core.Driver
		syncs  []panelapi.SyncNode
		specs  []panelapi.NodeSpec
	}
	byDriver := map[string]*bucket{}
	var names []string
	for i, n := range v.Nodes {
		drv, err := resolveNodeDriver(c, n)
		if err != nil {
			return nil, err
		}
		name := drv.Name()
		b := byDriver[name]
		if b == nil {
			b = &bucket{driver: drv}
			byDriver[name] = b
			names = append(names, name)
		}
		spec := t.Nodes[i]
		spec.Outbound = panelapi.OutboundSpec{Type: "direct"}
		b.syncs = append(b.syncs, n)
		b.specs = append(b.specs, spec)
	}
	slices.Sort(names)
	out := make([]renderedGroup, 0, len(names))
	for _, name := range names {
		b := byDriver[name]
		subTopo := panelapi.Topology{Nodes: b.specs}
		if err = core.ValidateTopologyCapabilities(subTopo, b.driver.Capabilities()); err != nil {
			return nil, err
		}
		if (name == "mita" || name == "hysteria") && len(subTopo.Nodes) != 1 {
			return nil, fmt.Errorf("adapter requires one inbound")
		}
		if name == "ssh" && c.attach {
			return nil, fmt.Errorf("native ssh requires generated config")
		}
		cfgPath := c.opts.ConfigPath
		if !c.attach && (len(names) > 1 || name != c.driver.Name() || cfgPath == "") {
			cfgPath = filepath.Join(c.dir, "config."+name+".json")
		}
		certPath, keyPath := c.cert, c.key
		if !c.attach && len(names) > 1 && certPath == "" && keyPath == "" && len(b.syncs) == 1 {
			certPath = filepath.Join(c.dir, "cert-"+b.syncs[0].NodeID+".pem")
			keyPath = filepath.Join(c.dir, "key-"+b.syncs[0].NodeID+".pem")
		}
		ir, err := core.BuildTopologyConfigIR(subTopo, configs, cfgPath, certPath, keyPath)
		if err != nil {
			return nil, err
		}
		// Dynamic egress rules must precede all forwarding rules in the core.
		if (name == "xray" || name == "singbox") && useProxyFor(name, c, v.Agent.NodeRateMbps, b.syncs) {
			ir.Routes = nil
		}
		if name == c.driver.Name() {
			ir.APIAddr = c.opts.APIAddr
		}
		data, err := b.driver.MarshalConfig(ir)
		if err != nil {
			return nil, err
		}
		if name == "singbox" {
			bin := "sing-box"
			if name == c.driver.Name() && c.opts.BinaryPath != "" {
				bin = c.opts.BinaryPath
			}
			if err = checkSingbox(ctx, bin, c.dir, data); err != nil {
				return nil, err
			}
		}
		out = append(out, renderedGroup{driver: b.driver, nodes: b.syncs, configPath: cfgPath, data: data})
	}
	return out, nil
}

func dynamicUsersFor(name string, c v2Options) bool {
	return name == "xray" || name == "singbox" || name == "mita" && c.driver.Name() == "mita" && c.egress.AllowDynamicUsers
}
func dynamicUsers(c v2Options) bool {
	return dynamicUsersFor(c.driver.Name(), c)
}
func supportsUserChains(name string, c v2Options) bool {
	return name == "ssh" || dynamicUsersFor(name, c) || (name == "hysteria" && !c.attach)
}
func hysteriaChainRoutes(v panelapi.SyncResponse, n panelapi.SyncNode) ([]core.EgressRoute, map[string]string, int64) {
	var defID int64
	if n.OutboundRef != "direct" {
		defID = v.Outbounds[n.OutboundRef].ID
	}
	seen := map[int64]bool{defID: true}
	if n.OutboundRef == "direct" {
		seen[0] = true
	}
	refs := make([]string, 0, len(n.ExtraOutbounds)+len(n.ChainLinks)+1)
	for _, ref := range n.ExtraOutbounds {
		if ref != n.OutboundRef {
			refs = append(refs, ref)
		}
	}
	for _, link := range n.ChainLinks {
		if link.OutboundRef != n.OutboundRef {
			refs = append(refs, link.OutboundRef)
		}
	}
	if n.OutboundRef != "direct" && (len(refs) > 0 || v.Outbounds["direct"].ID > 0) {
		refs = append(refs, "direct")
	}
	var routes []core.EgressRoute
	routeUsers := map[string]string{}
	for _, ref := range refs {
		if ref == n.OutboundRef {
			continue
		}
		var id int64
		if ref != "direct" {
			ob, ok := v.Outbounds[ref]
			if !ok {
				continue
			}
			id = ob.ID
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		user := "rt_" + strconv.FormatInt(id, 10)
		routes = append(routes, core.EgressRoute{OutboundID: id, Username: user})
		routeUsers[user] = ref
	}
	slices.SortFunc(routes, func(a, b core.EgressRoute) int { return cmp.Compare(a.OutboundID, b.OutboundID) })
	return routes, routeUsers, defID
}
func validateChains(c v2Options, v panelapi.SyncResponse) error {
	for _, n := range v.Nodes {
		if len(n.ChainLinks) == 0 {
			continue
		}
		drv, err := resolveNodeDriver(c, n)
		if err != nil {
			return err
		}
		if !supportsUserChains(drv.Name(), c) {
			return fmt.Errorf("%s chain_links require dynamic egress user passthrough", drv.Name())
		}
	}
	return nil
}
func useProxyFor(name string, c v2Options, nodeRateMbps int, nodes []panelapi.SyncNode) bool {
	if name == "ssh" {
		return false
	}
	if name == "hysteria" && c.attach && c.egress.ListenAddr == "" && nodeRateMbps == 0 {
		for _, n := range nodes {
			if n.OutboundRef != "direct" || len(n.ChainLinks) != 0 || n.RelayUUID != "" {
				return true
			}
		}
		return false
	}
	return true
}
func useProxy(c v2Options, v panelapi.SyncResponse) bool {
	return useProxyFor(c.driver.Name(), c, v.Agent.NodeRateMbps, v.Nodes)
}

func defaultDriverBinary(name string) string {
	if name == "singbox" {
		return "sing-box"
	}
	return name
}

func (r *v2Runtime) ensureIdleMitaStopped(ctx context.Context, hasMita bool) {
	if r.cfg.attach || hasMita {
		return
	}
	marker := filepath.Join(r.cfg.dir, "mita.managed")
	if _, err := os.Stat(marker); err != nil {
		return
	}
	bin := "mita"
	if r.cfg.driver.Name() == "mita" && r.cfg.opts.BinaryPath != "" {
		bin = r.cfg.opts.BinaryPath
	}
	stopManagedMitaFn(ctx, bin)
	_ = os.Remove(marker)
}

func (r *v2Runtime) start(ctx context.Context, v panelapi.SyncResponse) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var plan routingPlan
	groups, err := r.renderGroups(ctx, v, &plan)
	if err != nil {
		return err
	}
	c := r.cfg
	hasMita := slices.ContainsFunc(groups, func(g renderedGroup) bool { return g.driver.Name() == "mita" })
	r.ensureIdleMitaStopped(ctx, hasMita)
	if len(v.Nodes) == 0 {
		r.active = v
		r.intervals(v)
		return nil
	}
	if !c.attach {
		for _, g := range groups {
			if g.driver.Name() == "ssh" && g.configPath == "" {
				continue
			}
			if err = os.MkdirAll(filepath.Dir(g.configPath), 0700); err != nil {
				return err
			}
			if err = core.WriteFileWithMeta(g.configPath, ".agent-*.json", g.data, nil); err != nil {
				return err
			}
		}
	}
	defer func() {
		if err != nil {
			r.closeData()
		}
	}()
	// Resolve the attached frontend before its namesake companion appears.
	var attachedSingboxPID int
	if c.attach && c.driver.Name() == "singbox" && len(plan.children) > 0 {
		attachedSingboxPID, _ = core.ExternalProcessIdentity(0, cmp.Or(c.opts.BinaryPath, "sing-box"))
	}
	for _, child := range plan.children {
		if err = child.start(ctx, c.dir); err != nil {
			return err
		}
		r.companions = append(r.companions, child)
	}
	for _, g := range groups {
		name := g.driver.Name()
		var opts core.AttachOptions
		if name == c.driver.Name() {
			opts = c.opts
		}
		opts.StartupContext = ctx
		opts.ConfigPath = g.configPath
		if !c.attach {
			switch name {
			case "xray", "singbox", "hysteria":
				if name != c.driver.Name() || !opts.HasStartCommand() {
					subcmd := "run"
					if name == "hysteria" {
						subcmd = "server"
					}
					opts.BinaryPath = cmp.Or(opts.BinaryPath, defaultDriverBinary(name))
					opts.ManagedArgs = []string{subcmd, "-c", g.configPath}
					opts.ExecStart = ""
				}
			case "mita":
				opts.BinaryPath = cmp.Or(opts.BinaryPath, "mita")
				opts.StopOnClose = true
				if name != c.driver.Name() {
					opts.ManagedArgs = nil
					opts.ExecStart = ""
				}
				_ = os.WriteFile(filepath.Join(c.dir, "mita.managed"), []byte("1\n"), 0600)
			case "ssh":
				opts.ManagedArgs = nil
				opts.ExecStart = ""
			}
		}
		if len(g.nodes) == 1 {
			opts.InboundTag = g.nodes[0].InboundTag()
		} else {
			opts.InboundTag = ""
		}
		opts.InboundFlows = map[string]core.FlowOverride{}
		for _, n := range g.nodes {
			if n.VLESS != nil {
				opts.InboundFlows[n.InboundTag()] = core.FlowOverride{Flow: n.VLESS.Flow, Set: true}
			}
		}
		var slotProxy *egress.Server
		var hyRouteUsers map[string]string
		if useProxyFor(name, c, v.Agent.NodeRateMbps, g.nodes) {
			eg := c.egress
			if len(groups) > 1 || name != c.driver.Name() {
				eg.ListenAddr = ""
			}
			eg.InboundTag = opts.InboundTag
			eg.AllowDynamicUsers = dynamicUsersFor(name, c)
			eg.AccountDynamicUsers = eg.AllowDynamicUsers
			if c.attach && name == "hysteria" && !opts.HasStartCommand() && opts.ConfigPath != "" {
				eg.ListenAddr, eg.Username, eg.Password, err = hysteria.AttachedEgress(opts.ConfigPath, eg.ListenAddr)
				if err != nil {
					return err
				}
			}
			var hyRoutes []core.EgressRoute
			var hyDefID int64
			if name == "hysteria" && !c.attach && len(g.nodes) == 1 {
				hyRoutes, hyRouteUsers, hyDefID = hysteriaChainRoutes(v, g.nodes[0])
				if len(hyRoutes) > 0 {
					eg.RequireAuth = true
				}
			}
			slotProxy, err = egress.StartServer(eg, r.hook)
			if err != nil {
				return err
			}
			if err = slotProxy.SetUpstreams(plan.routes, plan.defaults); err != nil {
				_ = slotProxy.Close()
				return err
			}
			if len(hyRouteUsers) > 0 {
				if err = slotProxy.SetRouteUsers(hyRouteUsers); err != nil {
					_ = slotProxy.Close()
					return err
				}
			}
			opts.EgressProxy = slotProxy.Endpoint()
			if len(hyRoutes) > 0 {
				opts.EgressProxy.DefaultOutboundID = hyDefID
				opts.EgressProxy.Routes = hyRoutes
			}
		} else if name == "ssh" {
			opts.Upstreams = plan.routes
		}
		eng, err := g.driver.NewEngine(opts, r.hook)
		if err != nil {
			if slotProxy != nil {
				_ = slotProxy.Close()
			}
			return err
		}
		slotPID := 0
		if c.attach && name == "singbox" {
			slotPID = attachedSingboxPID
		}
		slot := engineSlot{
			driver:         g.driver,
			nodes:          g.nodes,
			engine:         eng,
			proxy:          slotProxy,
			binaryPath:     opts.BinaryPath,
			managedPID:     slotPID,
			hasManagedArgs: len(opts.ManagedArgs) > 0,
		}
		if name == "hysteria" && !c.attach && len(g.nodes) == 1 && opts.EgressProxy != nil && len(opts.EgressProxy.Routes) > 0 {
			slot.routeChains = true
			slot.wiredRefs = map[string]bool{g.nodes[0].OutboundRef: true}
			for _, ref := range hyRouteUsers {
				slot.wiredRefs[ref] = true
			}
		}
		r.engines = append(r.engines, slot)
		if len(r.engines) == 1 {
			r.engine = eng
			r.proxy = slotProxy
		} else {
			r.engine = multiEngine(r.engines)
			r.proxy = nil
		}
		if err = eng.Start(); err != nil {
			return err
		}
		tags := eng.InboundTags()
		if len(tags) != len(g.nodes) {
			return fmt.Errorf("incomplete inbound set")
		}
		for _, n := range g.nodes {
			if !slices.Contains(tags, n.InboundTag()) {
				return fmt.Errorf("inbound missing at startup")
			}
		}
		if b, ok := r.box.State.TrackerBaselines[name]; ok {
			if p, ok := eng.(core.BaselineProvider); ok {
				p.ImportTrackerBaseline(b)
			}
		}
	}
	if len(r.engines) > 1 {
		r.engine = multiEngine(r.engines)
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
	// Check ManagedPID AFTER ApplyEngineByInboundContext because V2 managed sing-box
	// spawns its child process on the first complete config+user write.
	for i := range r.engines {
		if r.engines[i].driver.Name() != "ssh" && r.engines[i].hasManagedArgs {
			if p, ok := r.engines[i].engine.(interface{ ManagedPID() int }); ok {
				pid := p.ManagedPID()
				if pid <= 0 {
					return fmt.Errorf("missing managed core process")
				}
				r.engines[i].managedPID = pid
			}
		}
	}
	if err = probeEngineSlots(ctx, c, r.engines, r.companions...); err != nil {
		return err
	}
	for _, s := range r.engines {
		if s.driver.Name() != "ssh" {
			if err = s.engine.PollStats(ctx); err != nil {
				return err
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	r.active = v
	r.intervals(v)
	r.startCompanionMonitor()
	return nil
}

func (r *v2Runtime) startCompanionMonitor() {
	r.stopCompanionMonitor()
	if len(r.companions) == 0 {
		return
	}
	stop := make(chan struct{})
	r.stopCompanionMon = stop
	for _, child := range r.companions {
		if child == nil || child.exited == nil {
			continue
		}
		go func(ch *companion, stopCh <-chan struct{}) {
			select {
			case <-stopCh:
				return
			case <-ch.exited:
				if ch.stopping.Load() {
					return
				}
				select {
				case r.companionDied <- ch.name:
				default:
				}
			}
		}(child, stop)
	}
}

func (r *v2Runtime) stopCompanionMonitor() {
	if r.stopCompanionMon != nil {
		close(r.stopCompanionMon)
		r.stopCompanionMon = nil
	}
}

func (r *v2Runtime) cancelPrefetch() {
	r.prefetchMu.Lock()
	cancel := r.prefetchCancel
	r.prefetchCancel = nil
	r.prefetchRunning = false
	r.prefetchMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *v2Runtime) ensureSingboxReadySync(ctx context.Context, v panelapi.SyncResponse) error {
	if !needsSingboxCompanion(v) {
		return nil
	}
	if _, needDownload := resolveSingboxBinary(r.cfg.dir); !needDownload {
		return nil
	}
	dlCtx, cancel := context.WithTimeout(ctx, singboxDownloadTimeout)
	defer cancel()
	log.Printf("downloading pinned sing-box %s companion into %s", pinnedSingboxVersion, filepath.Join(r.cfg.dir, "bin"))
	_, err := ensureSingboxBinary(dlCtx, r.cfg.dir)
	return err
}

// ensureSingboxForTopologyAsync checks whether the sing-box companion binary is
// ready for v. When a download is needed, it triggers a background goroutine
// with an independent timeout so the active proxy stays online and the main
// event loop is never blocked.
func (r *v2Runtime) ensureSingboxForTopologyAsync(v panelapi.SyncResponse) bool {
	if !needsSingboxCompanion(v) {
		return true
	}
	if _, needDownload := resolveSingboxBinary(r.cfg.dir); !needDownload {
		return true
	}
	r.prefetchMu.Lock()
	if r.prefetchRunning || time.Now().Before(r.prefetchNextTry) {
		r.prefetchMu.Unlock()
		return false
	}
	parentCtx := r.runCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	dlCtx, cancel := context.WithTimeout(parentCtx, singboxDownloadTimeout)
	r.prefetchRunning = true
	r.prefetchCancel = cancel
	dir := r.cfg.dir
	r.prefetchMu.Unlock()

	log.Printf("prefetching pinned sing-box %s companion in background", pinnedSingboxVersion)
	go func() {
		defer cancel()
		_, err := ensureSingboxBinary(dlCtx, dir)
		r.prefetchMu.Lock()
		r.prefetchRunning = false
		r.prefetchCancel = nil
		if err != nil {
			r.prefetchNextTry = time.Now().Add(30 * time.Second)
			r.prefetchMu.Unlock()
			if parentCtx.Err() == nil {
				log.Printf("companion sing-box download failed (will retry): %v", err)
			}
			return
		}
		r.prefetchNextTry = time.Time{}
		r.prefetchMu.Unlock()
		log.Printf("downloaded pinned sing-box %s companion into %s", pinnedSingboxVersion, filepath.Join(dir, "bin"))
		select {
		case r.prefetchReady <- struct{}{}:
		default:
		}
	}()
	return false
}

func (r *v2Runtime) activeSlots() []engineSlot {
	if len(r.engines) > 0 {
		return r.engines
	}
	if r.engine != nil {
		return []engineSlot{{driver: r.cfg.driver, nodes: r.active.Nodes, engine: r.engine, proxy: r.proxy}}
	}
	return nil
}

func (r *v2Runtime) closeData() {
	r.stopCompanionMonitor()
	closedProxies := map[*egress.Server]bool{}
	closedEngines := map[core.Engine]bool{}
	for _, s := range r.engines {
		if s.proxy != nil && !closedProxies[s.proxy] {
			closedProxies[s.proxy] = true
			_ = s.proxy.Close()
		}
		if s.engine != nil && !closedEngines[s.engine] {
			closedEngines[s.engine] = true
			_ = s.engine.Close()
		}
	}
	r.engines = nil
	if r.proxy != nil && !closedProxies[r.proxy] {
		_ = r.proxy.Close()
	}
	r.proxy = nil
	if r.engine != nil {
		if _, isMulti := r.engine.(multiEngine); !isMulti && !closedEngines[r.engine] {
			_ = r.engine.Close()
		}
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
			err = r.ensureSingboxReadySync(ctx, v)
		}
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
		r.users = core.NewUserManagerWithOptions(0, !r.cfg.attach || r.cfg.driver.Capabilities().UserRateLimit)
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
				clearUnsupportedChainLinks(r.cfg, &next)
			}
			// Keep a non-chain Hysteria LastGood fallback free of candidate ChainLinks
			// (e.g. a link matching the fallback's own default OutboundRef).
			for i := range next.Nodes {
				if len(next.Nodes[i].ChainLinks) == 0 {
					continue
				}
				if drv, err := resolveNodeDriver(r.cfg, next.Nodes[i]); err == nil && drv.Name() == "hysteria" {
					if routes, _, _ := hysteriaChainRoutes(next, next.Nodes[i]); len(routes) == 0 {
						next.Nodes[i].ChainLinks = nil
					}
				}
			}
			if err = r.slots.SaveHot(next); err != nil {
				return err
			}
			good = next
		}
	}
	if err = r.ensureSingboxReadySync(ctx, good); err != nil {
		return err
	}
	return r.start(ctx, good)
}
func safeFailure(err error) string {
	switch {
	case errors.Is(err, errCompanionDownloadFailed):
		return "companion binary download failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "health probe timed out"
	case errors.Is(err, syscall.EADDRINUSE):
		return "listener address already in use"
	case errors.Is(err, hysteria.ErrUnsupportedChainVersion):
		return "hysteria requires v2.14.0+ for per-user chain routing"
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
	sameTopo := r.active.TopologyRev == v.TopologyRev && r.active.TopologyDigest == v.TopologyDigest
	if err := r.validateHotChains(next); err != nil {
		if sameTopo {
			return err
		}
		r.clearUnsupportedHotChains(&next)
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

func (r *v2Runtime) activeHysteriaSlot(tag string) (engineSlot, bool) {
	for _, s := range r.activeSlots() {
		if s.driver.Name() != "hysteria" {
			continue
		}
		for _, n := range s.nodes {
			if n.InboundTag() == tag {
				return s, true
			}
		}
	}
	return engineSlot{}, false
}

func (r *v2Runtime) allowsHotHysteriaLink(tag string, link panelapi.ChainLink) bool {
	if r.cfg.attach {
		return false
	}
	slot, ok := r.activeHysteriaSlot(tag)
	if !ok {
		return true
	}
	return slot.routeChains && slot.wiredRefs[link.OutboundRef]
}

func (r *v2Runtime) validateHotChains(v panelapi.SyncResponse) error {
	if err := validateChains(r.cfg, v); err != nil {
		return err
	}
	for _, n := range v.Nodes {
		if len(n.ChainLinks) == 0 {
			continue
		}
		drv, err := resolveNodeDriver(r.cfg, n)
		if err != nil {
			return err
		}
		if drv.Name() == "hysteria" {
			for _, link := range n.ChainLinks {
				if !r.allowsHotHysteriaLink(n.InboundTag(), link) {
					return fmt.Errorf("hysteria chain_link outbound %q is not pre-wired on active slot", link.OutboundRef)
				}
			}
		}
	}
	return nil
}

func (r *v2Runtime) clearUnsupportedHotChains(v *panelapi.SyncResponse) {
	clearUnsupportedChainLinks(r.cfg, v)
	for i := range v.Nodes {
		n := &v.Nodes[i]
		if len(n.ChainLinks) == 0 {
			continue
		}
		drv, err := resolveNodeDriver(r.cfg, *n)
		if err == nil && drv.Name() == "hysteria" {
			n.ChainLinks = slices.DeleteFunc(slices.Clone(n.ChainLinks), func(link panelapi.ChainLink) bool {
				return !r.allowsHotHysteriaLink(n.InboundTag(), link)
			})
		}
	}
}

func clearUnsupportedChainLinks(c v2Options, v *panelapi.SyncResponse) {
	for i := range v.Nodes {
		if drv, err := resolveNodeDriver(c, v.Nodes[i]); err != nil || !supportsUserChains(drv.Name(), c) {
			v.Nodes[i].ChainLinks = nil
		}
	}
}

func (r *v2Runtime) request() (panelapi.SyncRequest, error) {
	s := r.box.State
	caps, _ := json.Marshal(r.cfg.driver.Capabilities())
	agentCore := r.cfg.driver.Name()
	if len(r.engines) > 0 {
		names := make([]string, 0, len(r.engines))
		for _, slot := range r.engines {
			names = append(names, slot.driver.Name())
		}
		agentCore = strings.Join(names, ",")
	}
	q := panelapi.SyncRequest{ETag: r.etag, AgentRev: s.AckedTopologyRev, AgentCore: agentCore, AgentCaps: string(caps), LedgerEpoch: s.Epoch, LedgerAckedSeq: s.LastAckedSeq, LedgerPayloadHash: s.LastAckedHash, LedgerSealedSummary: r.box.SealedSummary()}
	if f, err := r.slots.Failure(); err != nil {
		return q, err
	} else if f != nil {
		// Only report negative attestation for revisions newer than what the panel
		// already considers acked. Reporting X-Agent-Failed-Rev <= AckedTopologyRev
		// (e.g. after a same-rev digest drift on panel upgrade) triggers HTTP 409
		// from the control plane and prevents automatic NextRetryAt recovery.
		if f.TopologyRev > s.AckedTopologyRev {
			q.AgentFailedRev = f.TopologyRev
			q.AgentFailedDigest = f.TopologyDigest
		}
		if ok, _ := r.slots.ShouldAttemptTopology(f.TopologyRev, f.TopologyDigest, time.Now()); ok {
			q.ETag = ""
		}
	}
	var pubKeys []string
	for _, slot := range r.activeSlots() {
		if src, ok := slot.engine.(interface{ SSHPublicKeys() []string }); ok {
			pubKeys = append(pubKeys, src.SSHPublicKeys()...)
		}
	}
	if len(pubKeys) > 0 {
		q.AgentSSHPubKeys = strings.Join(pubKeys, ",")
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
		allowed, failLock := r.slots.ShouldAttemptTopology(v.TopologyRev, v.TopologyDigest, time.Now())
		if same && failLock != nil && failLock.TopologyRev <= v.TopologyRev {
			_ = r.slots.ClearFailureLock()
		}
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
			if !r.ensureSingboxForTopologyAsync(v) {
				r.etag = ""
				if hotErr := r.applyHot(ctx, v); hotErr != nil {
					return false, hotErr
				}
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
	for _, slot := range r.activeSlots() {
		if slot.engine == nil || slot.driver.Name() == "ssh" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := slot.engine.PollStats(ctx)
		cancel()
		if err != nil {
			r.reseed = true
			log.Print("conflict baseline sample failed, awaiting a fresh sample")
		}
	}
	r.hook.CommitSnapshot(r.hook.SnapshotDelta())
}
func (r *v2Runtime) sample(ctx context.Context, final bool) error {
	slots := r.activeSlots()
	if len(slots) == 0 {
		return nil
	}
	var pollErr error
	nodeDriver := make(map[string]string, len(r.active.Nodes))
	slotRouteChains := make(map[string]bool, len(r.active.Nodes))
	for _, slot := range slots {
		for _, n := range slot.nodes {
			tag := n.InboundTag()
			nodeDriver[tag] = slot.driver.Name()
			if slot.routeChains {
				slotRouteChains[tag] = true
			}
		}
		if slot.engine != nil && slot.driver.Name() != "ssh" {
			sampleCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			pollErr = errors.Join(pollErr, slot.engine.PollStats(sampleCtx))
			cancel()
		}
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
		drvName := cmp.Or(nodeDriver[inbound], r.cfg.driver.Name())
		key := n.Key()
		if tagged {
			key += "@" + suffix
		} else if n.OutboundRef != "direct" && !dynamicUsersFor(drvName, r.cfg) && drvName != "ssh" && !slotRouteChains[inbound] {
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
	if !r.reseed {
		for _, slot := range slots {
			if p, ok := slot.engine.(core.BaselineProvider); ok {
				if b, ok := p.ExportTrackerBaseline(); ok {
					if baselines == nil {
						baselines = map[string]panelapi.TrackerBaseline{}
					}
					baselines[slot.driver.Name()] = b
				} else if pollErr != nil && r.box.State.TrackerBaselines != nil {
					if prev, has := r.box.State.TrackerBaselines[slot.driver.Name()]; has {
						if baselines == nil {
							baselines = map[string]panelapi.TrackerBaseline{}
						}
						baselines[slot.driver.Name()] = prev
					}
				}
			}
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
	if !r.transition {
		return nil
	}
	slots := r.activeSlots()
	var external []engineSlot
	for _, slot := range slots {
		if slot.engine == nil || slot.driver.Name() == "ssh" {
			continue
		}
		if child, ok := slot.engine.(interface{ ManagedPID() int }); ok && child.ManagedPID() > 0 {
			continue
		}
		external = append(external, slot)
	}
	if len(external) == 0 {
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
	for _, slot := range external {
		var err error
		if engine, ok := slot.engine.(core.ContextUserApplier); ok {
			err = engine.ApplyUsersByInboundContext(ctx, empty, old)
		} else {
			err = slot.engine.ApplyUsersByInbound(empty, old)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *v2Runtime) shutdown() error {
	r.cancelPrefetch()
	r.stopCompanionMonitor()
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
	slots := r.activeSlots()
	for i := range r.engines {
		if r.engines[i].engine != nil && r.engines[i].driver.Name() == "ssh" {
			closed := r.engines[i].engine
			if err := closed.Close(); err != nil {
				log.Print(err)
			}
			r.engines[i].engine = nil
			if r.engine == closed {
				r.engine = nil
			}
		}
	}
	if len(r.engines) == 0 && r.engine != nil && r.cfg.driver.Name() == "ssh" {
		if err := r.engine.Close(); err != nil {
			log.Print(err)
		}
		r.engine = nil
	}
	drainedProxies := map[*egress.Server]bool{}
	for _, s := range slots {
		if s.proxy != nil && !drainedProxies[s.proxy] {
			drainedProxies[s.proxy] = true
			s.proxy.Drain()
		}
	}
	if r.proxy != nil && !drainedProxies[r.proxy] {
		r.proxy.Drain()
	}
	if len(slots) > 0 {
		// Ensure final sample runs even when native ssh was the sole slot and closed above.
		if len(r.activeSlots()) == 0 {
			r.engines = []engineSlot{{driver: slots[0].driver, nodes: slots[0].nodes}}
		}
	}
	err := r.sample(context.Background(), true)
	if err == nil {
		err = r.box.Freeze()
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
		case name := <-r.companionDied:
			log.Printf("companion %s exited unexpectedly; restarting to self-heal", name)
			restart = true
			continue
		case <-r.prefetchReady:
			now = time.Now()
			syncAt = now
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
