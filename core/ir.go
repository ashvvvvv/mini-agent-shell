package core

// ConfigIR is the core-agnostic configuration Intermediate Representation produced
// from Xboard/UniProxy node metadata and topology definitions. Core drivers only
// translate ConfigIR into their native configuration format via Driver.MarshalConfig.
type ConfigIR struct {
	LocalRelays   []LocalRelay  `json:"-"`
	APIAddr       string        `json:"api_addr,omitempty"`
	LogLevel      string        `json:"log_level,omitempty"`
	Inbounds      []InboundIR   `json:"inbounds"`
	Outbounds     []OutboundIR  `json:"outbounds"`
	Routes        []RouteRuleIR `json:"routes,omitempty"`
	FinalOutbound string        `json:"final_outbound"`
}

// LocalRelay routes an authenticated loopback SOCKS listener to one native
// outbound after the agent has counted and limited the traffic.
type LocalRelay struct {
	Tag, OutboundTag, Username, Password string
	Port                                 int
}

// InboundIR describes a single normalized inbound listener (currently "vless" or "hysteria2").
type InboundIR struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	Port     int    `json:"port"`

	// VLESS fields
	Flow       string     `json:"flow,omitempty"`
	Decryption string     `json:"decryption,omitempty"`
	Reality    *RealityIR `json:"reality,omitempty"`

	// Hysteria2 fields
	TLS                   *TLSIR `json:"tls,omitempty"`
	UpMbps                int    `json:"up_mbps,omitempty"`
	DownMbps              int    `json:"down_mbps,omitempty"`
	IgnoreClientBandwidth bool   `json:"ignore_client_bandwidth,omitempty"`
	ObfsType              string `json:"obfs_type,omitempty"`
	ObfsPassword          string `json:"obfs_password,omitempty"`

	// AnyTLS fields
	PaddingScheme []string `json:"padding_scheme,omitempty"`

	// Mieru fields
	Mieru *MieruIR `json:"mieru,omitempty"`

	// SSH fields
	SSH *SSHIR `json:"ssh,omitempty"`

	// Optional admin-supplied inbound JSON patch merged before locking invariants.
	CoreOverride map[string]any `json:"core_override,omitempty"`
}

// SSHIR holds normalized SSH tunnel server inbound parameters.
type SSHIR struct {
	HostPrivateKey string `json:"host_private_key_ed25519,omitempty"`
	HostKeyPath    string `json:"host_key_path,omitempty"`
}

// MieruPortBindingIR represents one Mieru port or port-range listener binding.
type MieruPortBindingIR struct {
	Port      int    `json:"port,omitempty"`
	PortRange string `json:"port_range,omitempty"`
	Protocol  string `json:"protocol"` // "TCP" or "UDP"
}

// MieruIR holds normalized Mieru server inbound parameters.
type MieruIR struct {
	PortBindings        []MieruPortBindingIR `json:"port_bindings"`
	MTU                 int                  `json:"mtu,omitempty"`
	TrafficPattern      string               `json:"traffic_pattern,omitempty"`
	TCPIdleTimeout      string               `json:"tcp_idle_timeout,omitempty"`
	UserHintIsMandatory bool                 `json:"user_hint_is_mandatory,omitempty"`
}

// RealityIR holds normalized REALITY TLS camouflage parameters.
type RealityIR struct {
	Dest          string   `json:"dest"`
	HandshakeHost string   `json:"handshake_host"`
	HandshakePort int      `json:"handshake_port"`
	Xver          uint64   `json:"xver,omitempty"`
	ServerName    string   `json:"server_name"`
	ServerNames   []string `json:"server_names"`
	PrivateKey    string   `json:"private_key"`
	ShortIDs      []string `json:"short_ids"`
	Mldsa65Seed   string   `json:"mldsa65_seed,omitempty"`
}

// TLSIR holds standard TLS certificate and ALPN parameters.
type TLSIR struct {
	ServerName string   `json:"server_name"`
	ALPN       []string `json:"alpn,omitempty"`
	CertPath   string   `json:"cert_path"`
	KeyPath    string   `json:"key_path"`
}

// OutboundIR describes a normalized outbound ("direct", "block", "shadowsocks", or "socks5").
type OutboundIR struct {
	Tag        string `json:"tag"`
	Protocol   string `json:"protocol"`
	Server     string `json:"server,omitempty"`
	Port       int    `json:"port,omitempty"`
	Username   string `json:"username,omitempty"`
	Method     string `json:"method,omitempty"`
	Password   string `json:"password,omitempty"`
	Plugin     string `json:"plugin,omitempty"`
	PluginOpts string `json:"plugin_opts,omitempty"`
}

// RouteRuleIR maps traffic arriving on InboundTag to OutboundTag.
type RouteRuleIR struct {
	InboundTag  string `json:"inbound_tag"`
	OutboundTag string `json:"outbound_tag"`
}
