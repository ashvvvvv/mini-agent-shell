package core

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"mini-agent-shell/counter"
	"mini-agent-shell/panelapi"
)

// EgressRoute maps a static local SOCKS5 username to a panel outbound ID for
// cores that dispatch per-user chains via ACL rules (e.g. Hysteria v2.14+).
type EgressRoute struct {
	OutboundID int64
	Username   string
}

// EgressEndpoint describes the local SOCKS5 rate-limiting proxy managed by the
// shell so an external official binary can route outbound traffic through it.
type EgressEndpoint struct {
	Host              string
	Port              int
	Username          string
	Password          string
	UserPassthrough   bool // If true, external core passes real session username (e.g. "$USER") for per-UUID auth/stats/rate-limit/kick
	DefaultOutboundID int64
	Routes            []EgressRoute
}

// FlowOverride carries an explicit VLESS flow value resolved from an
// authoritative source (such as the panel's UniProxy/config API).
// Set distinguishes an explicit empty flow ("") from "unspecified".
type FlowOverride struct {
	Flow string
	Set  bool
}

// AttachOptions configures how a sidecar Driver attaches to (or optionally
// launches) an existing official proxy core binary on the host.
type AttachOptions struct {
	// StartupContext bounds external API discovery for a candidate.
	StartupContext   context.Context
	LocalRelays      []LocalRelay
	Upstreams        map[string]string       // V2 native SSH routes by outbound reference
	ManagedArgs      []string                // V2 generated configuration, launched directly without a shell
	ConfigPath       string                  // Optional base core config path; empty = inspect live running core in attach mode
	BinaryPath       string                  // Path to host official binary (e.g. "mita", "/usr/bin/mita", "xray")
	APIAddr          string                  // Optional external core control API address (e.g. "127.0.0.1:10085" for xray)
	ExecStart        string                  // Optional startup command if the core is not managed externally by systemd
	InboundTag       string                  // Optional logical inbound tag for traffic attribution (default core-specific)
	EgressProxy      *EgressEndpoint         // Optional local SOCKS5 rate-limiting proxy managed by the shell
	HY2Tuning        HY2Tuning               // Optional Hysteria2 bandwidth overrides for hysteria adapters
	InboundFlows     map[string]FlowOverride // Optional per-inbound VLESS flow overrides (e.g. from panel UniProxy/config)
	DefaultVLESSFlow FlowOverride            // Optional single-inbound VLESS flow override when managing one inbound
	StopOnClose      bool                    // Stop managed host daemon (e.g. `mita stop`) on Engine.Close()
}

// StartContext keeps legacy attaches unbounded unless a caller supplied a deadline.
func (o AttachOptions) StartContext() context.Context {
	if o.StartupContext != nil {
		return o.StartupContext
	}
	return context.Background()
}

func (o AttachOptions) HasStartCommand() bool {
	return len(o.ManagedArgs) > 0 || strings.TrimSpace(o.ExecStart) != ""
}

// StartCommand preserves the V1 shell command and keeps the PID of a generated
// core as the direct child for signal delivery and counter attribution.
func (o AttachOptions) StartCommand() *exec.Cmd {
	if len(o.ManagedArgs) > 0 {
		return exec.Command(o.BinaryPath, o.ManagedArgs...)
	}
	if runtime.GOOS == "windows" {
		return exec.Command("cmd", "/C", o.ExecStart)
	}
	return exec.Command("sh", "-c", o.ExecStart)
}

type ContextUserApplier interface {
	ApplyUsersByInboundContext(context.Context, map[string][]panelapi.User, map[string]map[int]panelapi.User) error
}

type BaselineProvider interface {
	ExportTrackerBaseline() (panelapi.TrackerBaseline, bool)
	ImportTrackerBaseline(panelapi.TrackerBaseline)
}

// Engine provides the runtime lifecycle of a native or external adapter.
type Engine interface {
	Start() error
	Close() error
	InboundTags() []string
	ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error
	PollStats(ctx context.Context) error
}

// Driver is the pluggable external-core adapter factory. Adding support for
// another host binary (xray, hysteria, sing-box, etc.) only requires registering
// a pure-stdlib Driver implementation via RegisterDriver.
type Driver interface {
	Name() string
	DefaultNodeType() string
	DefaultInboundTag() string
	Capabilities() BuildCapabilities
	MarshalConfig(ir ConfigIR) ([]byte, error)
	NewEngine(opts AttachOptions, hook *TrafficHook) (Engine, error)
}

// XboardGenerateOptions holds core-agnostic parameters for generating a core
// configuration file from an Xboard / UniProxy panel.
type XboardGenerateOptions struct {
	PanelURL        string
	PanelToken      string
	PanelNodeID     string
	PanelNodeType   string
	NodeMode        string
	VLESSNodeID     string
	HY2NodeID       string
	MieruNodeID     string
	AnyTLSNodeID    string
	SSHNodeID       string
	Out             string
	NodeTypeOutPath string
	CertPath        string
	KeyPath         string
}

func NormalizeNodeMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "vless", "vless-reality", "reality":
		return "vless"
	case "hy2", "hysteria", "hysteria2":
		return "hy2"
	case "mieru", "mita":
		return "mieru"
	case "anytls":
		return "anytls"
	case "ssh", "ssh-tunnel":
		return "ssh"
	case "both", "dual", "all":
		return "both"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

// HY2Tuning holds runtime overrides for Hysteria2 server bandwidth / Brutal CC.
type HY2Tuning struct {
	Enabled               bool
	UpMbps                int
	DownMbps              int
	IgnoreClientBandwidth bool
	BrutalDebug           bool
}

// BuildCapabilities describes the protocol and feature set supported by an adapter.
type BuildCapabilities struct {
	BuildID             string `json:"build_id"`
	CoreType            string `json:"core_type"`
	Mode                string `json:"mode"`
	VLESSInbound        bool   `json:"vless_inbound"`
	Hysteria2Inbound    bool   `json:"hysteria2_inbound"`
	MieruInbound        bool   `json:"mieru_inbound"`
	AnyTLSInbound       bool   `json:"anytls_inbound"`
	SSHInbound          bool   `json:"ssh_inbound"`
	ShadowsocksOutbound bool   `json:"shadowsocks_outbound"`
	DirectOutbound      bool   `json:"direct_outbound"`
	UserRateLimit       bool   `json:"user_rate_limit"`
}

func ValidateTopologyCapabilities(topology panelapi.Topology, caps BuildCapabilities) error {
	for _, node := range topology.Nodes {
		switch node.PanelNodeType() {
		case "vless":
			if !caps.VLESSInbound {
				return fmt.Errorf("adapter %q does not support vless inbound", caps.BuildID)
			}
		case "hysteria":
			if !caps.Hysteria2Inbound {
				return fmt.Errorf("adapter %q does not support hysteria2 inbound", caps.BuildID)
			}
		case "mieru":
			if !caps.MieruInbound {
				return fmt.Errorf("adapter %q does not support mieru inbound", caps.BuildID)
			}
		case "anytls":
			if !caps.AnyTLSInbound {
				return fmt.Errorf("adapter %q does not support anytls inbound", caps.BuildID)
			}
		case "ssh":
			if !caps.SSHInbound {
				return fmt.Errorf("adapter %q does not support ssh inbound", caps.BuildID)
			}
		}
		if strings.EqualFold(node.Outbound.Type, "shadowsocks") || strings.EqualFold(node.Outbound.Type, "ss") {
			if !caps.ShadowsocksOutbound {
				return fmt.Errorf("adapter %q does not support shadowsocks outbound", caps.BuildID)
			}
		}
	}
	return nil
}

// TrafficHook manages per-inbound traffic counters and bridges user resolution
// and directional token-bucket rate limiters between the shell, external core
// stats collectors (PollStats), and the local SOCKS5 egress proxy (WrapConn).
type TrafficHook struct {
	byInbound sync.Map
	users     *UserManager
}

func NewTrafficHook(users *UserManager) *TrafficHook {
	return &TrafficHook{users: users}
}

func (h *TrafficHook) Users() *UserManager {
	return h.users
}

func (h *TrafficHook) ResolveUser(user string) string {
	if h.users != nil {
		return h.users.Resolve(user)
	}
	return user
}

func (h *TrafficHook) tc(tag string) *counter.TrafficCounter {
	if tag == "" {
		tag = "default"
	}
	if v, ok := h.byInbound.Load(tag); ok {
		return v.(*counter.TrafficCounter)
	}
	c := counter.NewTrafficCounter()
	v, _ := h.byInbound.LoadOrStore(tag, c)
	return v.(*counter.TrafficCounter)
}

func TrafficTag(tag string, outboundID int64) string {
	if outboundID > 0 {
		return tag + "@" + strconv.FormatInt(outboundID, 10)
	}
	return tag
}

// Storage returns the atomic TrafficStorage for (inboundTag, resolvedUser).
func (h *TrafficHook) Storage(inboundTag, rawUser string) *counter.TrafficStorage {
	return h.tc(inboundTag).GetCounter(h.ResolveUser(rawUser))
}

func (h *TrafficHook) DirectionalLimiters(user string) (nodeRead, nodeWrite, userRead, userWrite *counter.RateLimiter) {
	if h.users == nil {
		return nil, nil, nil, nil
	}
	return h.users.DirectionalLimiters(user)
}

// WrapConn wraps a standard net.Conn with per-inbound atomic traffic counting
// and dual-layer directional token-bucket rate limiting.
func (h *TrafficHook) WrapConn(conn net.Conn, inboundTag, rawUser string) net.Conn {
	if rawUser == "" || conn == nil {
		return conn
	}
	nodeRead, nodeWrite, userRead, userWrite := h.DirectionalLimiters(rawUser)
	conn = counter.NewConnCounter(conn, h.Storage(inboundTag, rawUser))
	conn = counter.NewRateLimitedConn(conn, nodeRead, nodeWrite)
	conn = counter.NewRateLimitedConn(conn, userRead, userWrite)
	return conn
}

// WrapRateLimitOnly wraps a net.Conn with directional token-bucket rate limiters
// without incrementing TrafficCounter (used when per-user bytes are already
// accounted accurately via the external core's control-plane stats API).
func (h *TrafficHook) WrapRateLimitOnly(conn net.Conn, rawUser string) net.Conn {
	if conn == nil {
		return conn
	}
	nodeRead, nodeWrite, userRead, userWrite := h.DirectionalLimiters(rawUser)
	conn = counter.NewRateLimitedConn(conn, nodeRead, nodeWrite)
	conn = counter.NewRateLimitedConn(conn, userRead, userWrite)
	return conn
}

func (h *TrafficHook) Snapshot(reset bool) map[string]map[string][2]int64 {
	out := map[string]map[string][2]int64{}
	h.byInbound.Range(func(k, v any) bool {
		out[k.(string)] = v.(*counter.TrafficCounter).Snapshot(reset)
		return true
	})
	return out
}

func (h *TrafficHook) SnapshotDelta() map[string]map[string][2]int64 {
	out := map[string]map[string][2]int64{}
	h.byInbound.Range(func(k, v any) bool {
		delta := v.(*counter.TrafficCounter).SnapshotDelta()
		if len(delta) > 0 {
			out[k.(string)] = delta
		}
		return true
	})
	return out
}

func (h *TrafficHook) CommitSnapshot(snapshot map[string]map[string][2]int64) {
	for inboundTag, users := range snapshot {
		if v, ok := h.byInbound.Load(inboundTag); ok {
			v.(*counter.TrafficCounter).CommitSnapshot(users)
		}
	}
}

func (h *TrafficHook) RemoveAbsent(active map[string]struct{}) {
	h.byInbound.Range(func(k, v any) bool {
		v.(*counter.TrafficCounter).RemoveAbsent(active)
		return true
	})
}
