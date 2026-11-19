package core

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"mini-xray-agent/counter"
	"mini-xray-agent/panelapi"
)

// Engine is the decoupled proxy core instance contract used by the outer shell.
// Any proxy core (Xray-core, sing-box, mihomo, etc.) only needs to implement
// these 4 methods to plug into the shell's lifecycle and live user hot-reload.
type Engine interface {
	Start() error
	Close() error
	InboundTags() []string
	ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error
}

// Driver is the pluggable core factory contract. Switching the underlying proxy
// core (e.g. from Xray to sing-box or another engine) requires zero changes to
// the outer shell—only providing a Driver implementation.
type Driver interface {
	Name() string
	Capabilities() BuildCapabilities
	MarshalConfig(ir ConfigIR) ([]byte, error)
	NewEngineFromFile(path string, tuning HY2Tuning, hook *TrafficHook) (Engine, error)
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
	case "mieru":
		return "mieru"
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

// BuildCapabilities describes the compiled-in protocol and feature set.
type BuildCapabilities struct {
	BuildID             string `json:"build_id"`
	CoreType            string `json:"core_type"`
	VLESSInbound        bool   `json:"vless_inbound"`
	Hysteria2Inbound    bool   `json:"hysteria2_inbound"`
	MieruInbound        bool   `json:"mieru_inbound"`
	ShadowsocksOutbound bool   `json:"shadowsocks_outbound"`
	DirectOutbound      bool   `json:"direct_outbound"`
	UserRateLimit       bool   `json:"user_rate_limit"`
}

func ValidateTopologyCapabilities(topology panelapi.Topology, caps BuildCapabilities) error {
	for _, node := range topology.Nodes {
		switch node.PanelNodeType() {
		case "vless":
			if !caps.VLESSInbound {
				return fmt.Errorf("build %q does not include vless inbound", caps.BuildID)
			}
		case "hysteria":
			if !caps.Hysteria2Inbound {
				return fmt.Errorf("build %q does not include hysteria2 inbound", caps.BuildID)
			}
		case "mieru":
			if !caps.MieruInbound {
				return fmt.Errorf("build %q does not include mieru inbound", caps.BuildID)
			}
		}
		if strings.EqualFold(node.Outbound.Type, "shadowsocks") || strings.EqualFold(node.Outbound.Type, "ss") {
			if !caps.ShadowsocksOutbound {
				return fmt.Errorf("build %q does not include shadowsocks outbound", caps.BuildID)
			}
		}
	}
	return nil
}

// TrafficHook manages per-inbound traffic counters and bridges user resolution
// and directional token-bucket rate limiters between the shell and any Engine.
// It supports both:
//   - net.Conn wrapping via WrapConn (for net.Conn-based cores like sing-box)
//   - direct Storage + DirectionalLimiters access (for buffer/Link-based cores like Xray)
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
// and dual-layer directional token-bucket rate limiting. Cores that expose
// routed net.Conn hooks (such as sing-box) can call WrapConn directly.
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
