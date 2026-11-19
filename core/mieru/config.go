package mieru

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"mini-xray-agent/core"

	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type parsedConfig struct {
	Inbounds  []inboundSpec
	Outbounds map[string]outboundSpec
	Routes    map[string]string // inboundTag -> outboundTag
	Final     string
}

type inboundSpec struct {
	Tag                 string
	Listen              string
	PortBindings        []*appctlpb.PortBinding
	MTU                 int
	TrafficPattern      *appctlpb.TrafficPattern
	TCPIdleTimeout      string
	UserHintIsMandatory bool
	Users               []*appctlpb.User
}

type outboundSpec struct {
	Tag      string
	Protocol string // "direct", "block", "shadowsocks"
	Server   string
	Port     int
	Method   string
	Password string
}

type rawRootConfig struct {
	Log       *rawLogConfig       `json:"log,omitempty"`
	Inbounds  []rawInboundConfig  `json:"inbounds,omitempty"`
	Outbounds []rawOutboundConfig `json:"outbounds,omitempty"`
	Routing   *rawRoutingConfig   `json:"routing,omitempty"`
	Route     *rawRoutingConfig   `json:"route,omitempty"`

	// Official mita standalone config compatibility fields:
	PortBindings     []rawPortBinding    `json:"portBindings,omitempty"`
	PortBindingsAlt  []rawPortBinding    `json:"port_bindings,omitempty"`
	Users            []rawMieruUser      `json:"users,omitempty"`
	MTU              int                 `json:"mtu,omitempty"`
	ListenIPAddress  string              `json:"listenIPAddress,omitempty"`
	ListenIPAddrAlt  string              `json:"listen_ip_address,omitempty"`
	TrafficPattern   json.RawMessage     `json:"trafficPattern,omitempty"`
	TrafficPatAlt    json.RawMessage     `json:"traffic_pattern,omitempty"`
	AdvancedSettings *rawAdvancedSetting `json:"advancedSettings,omitempty"`
	AdvancedAlt      *rawAdvancedSetting `json:"advanced_settings,omitempty"`
}

type rawLogConfig struct {
	LogLevel string `json:"loglevel,omitempty"`
	Level    string `json:"level,omitempty"`
}

type rawPortBinding struct {
	Port         int    `json:"port,omitempty"`
	PortRange    string `json:"portRange,omitempty"`
	PortRangeAlt string `json:"port_range,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
}

type rawMieruUser struct {
	Name           string `json:"name,omitempty"`
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"`
	HashedPassword string `json:"hashedPassword,omitempty"`
	HashedAlt      string `json:"hashed_password,omitempty"`
	UUID           string `json:"uuid,omitempty"`
}

type rawAdvancedSetting struct {
	TCPIdleTimeout      string `json:"tcpIdleTimeout,omitempty"`
	TCPIdleTimeoutAlt   string `json:"tcp_idle_timeout,omitempty"`
	UserHintIsMandatory bool   `json:"userHintIsMandatory,omitempty"`
	UserHintAlt         bool   `json:"user_hint_is_mandatory,omitempty"`
}

type rawInboundConfig struct {
	Tag                 string              `json:"tag,omitempty"`
	Protocol            string              `json:"protocol,omitempty"`
	Type                string              `json:"type,omitempty"`
	Listen              string              `json:"listen,omitempty"`
	ListenIPAddress     string              `json:"listenIPAddress,omitempty"`
	Port                int                 `json:"port,omitempty"`
	PortRange           string              `json:"portRange,omitempty"`
	PortRangeAlt        string              `json:"port_range,omitempty"`
	Transport           string              `json:"transport,omitempty"`
	PortBindings        []rawPortBinding    `json:"portBindings,omitempty"`
	PortBindingsAlt     []rawPortBinding    `json:"port_bindings,omitempty"`
	MTU                 int                 `json:"mtu,omitempty"`
	TrafficPattern      json.RawMessage     `json:"trafficPattern,omitempty"`
	TrafficPatAlt       json.RawMessage     `json:"traffic_pattern,omitempty"`
	TCPIdleTimeout      string              `json:"tcpIdleTimeout,omitempty"`
	TCPIdleTimeoutAlt   string              `json:"tcp_idle_timeout,omitempty"`
	UserHintIsMandatory bool                `json:"userHintIsMandatory,omitempty"`
	UserHintAlt         bool                `json:"user_hint_is_mandatory,omitempty"`
	AdvancedSettings    *rawAdvancedSetting `json:"advancedSettings,omitempty"`
	Users               []rawMieruUser      `json:"users,omitempty"`
}

type rawOutboundConfig struct {
	Tag        string          `json:"tag,omitempty"`
	Protocol   string          `json:"protocol,omitempty"`
	Type       string          `json:"type,omitempty"`
	Server     string          `json:"server,omitempty"`
	Port       int             `json:"port,omitempty"`
	ServerPort int             `json:"server_port,omitempty"`
	Method     string          `json:"method,omitempty"`
	Password   string          `json:"password,omitempty"`
	Settings   json.RawMessage `json:"settings,omitempty"`
}

type rawRoutingConfig struct {
	Rules []rawRouteRule `json:"rules,omitempty"`
	Final string         `json:"final,omitempty"`
}

type rawRouteRule struct {
	InboundTag  []string `json:"inboundTag,omitempty"`
	Inbound     []string `json:"inbound,omitempty"`
	OutboundTag string   `json:"outboundTag,omitempty"`
	Outbound    string   `json:"outbound,omitempty"`
}

// MarshalConfigIR serializes a core-agnostic ConfigIR into Mieru driver JSON.
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	logLevel := firstNonEmpty(ir.LogLevel, "warning")

	inbounds := make([]any, 0, len(ir.Inbounds))
	for _, in := range ir.Inbounds {
		if !strings.EqualFold(strings.TrimSpace(in.Protocol), "mieru") {
			return nil, fmt.Errorf("mieru driver only supports mieru inbounds, got %q", in.Protocol)
		}
		if in.Mieru == nil || len(in.Mieru.PortBindings) == 0 {
			return nil, fmt.Errorf("mieru inbound %q has no port bindings", in.Tag)
		}
		pbs := make([]any, 0, len(in.Mieru.PortBindings))
		for _, b := range in.Mieru.PortBindings {
			item := map[string]any{
				"protocol": strings.ToUpper(firstNonEmpty(b.Protocol, "TCP")),
			}
			if b.PortRange != "" {
				item["portRange"] = b.PortRange
			} else if b.Port > 0 {
				item["port"] = b.Port
			}
			pbs = append(pbs, item)
		}
		m := map[string]any{
			"tag":          firstNonEmpty(in.Tag, "mieru-in"),
			"protocol":     "mieru",
			"listen":       core.DefaultListen(in.Listen),
			"portBindings": pbs,
			"users":        []any{},
		}
		if in.Mieru.MTU > 0 {
			m["mtu"] = in.Mieru.MTU
		}
		if in.Mieru.TrafficPattern != "" {
			m["trafficPattern"] = in.Mieru.TrafficPattern
		}
		if in.Mieru.TCPIdleTimeout != "" {
			m["tcpIdleTimeout"] = in.Mieru.TCPIdleTimeout
		}
		if in.Mieru.UserHintIsMandatory {
			m["userHintIsMandatory"] = true
		}
		inbounds = append(inbounds, m)
	}

	outbounds := make([]any, 0, len(ir.Outbounds))
	if len(ir.Outbounds) == 0 {
		outbounds = append(outbounds,
			map[string]any{"tag": "direct", "protocol": "direct"},
			map[string]any{"tag": "block", "protocol": "block"},
		)
	} else {
		for _, out := range ir.Outbounds {
			switch strings.ToLower(strings.TrimSpace(out.Protocol)) {
			case "direct", "freedom":
				outbounds = append(outbounds, map[string]any{
					"tag":      firstNonEmpty(out.Tag, "direct"),
					"protocol": "direct",
				})
			case "block", "blackhole":
				outbounds = append(outbounds, map[string]any{
					"tag":      firstNonEmpty(out.Tag, "block"),
					"protocol": "block",
				})
			case "shadowsocks", "ss":
				outbounds = append(outbounds, map[string]any{
					"tag":      out.Tag,
					"protocol": "shadowsocks",
					"server":   out.Server,
					"port":     out.Port,
					"method":   out.Method,
					"password": out.Password,
				})
			default:
				return nil, fmt.Errorf("unsupported outbound protocol %q", out.Protocol)
			}
		}
	}

	routing := map[string]any{
		"final": firstNonEmpty(ir.FinalOutbound, "direct"),
	}
	if len(ir.Routes) > 0 {
		rules := make([]any, 0, len(ir.Routes))
		for _, r := range ir.Routes {
			rules = append(rules, map[string]any{
				"inboundTag":  []string{r.InboundTag},
				"outboundTag": r.OutboundTag,
			})
		}
		routing["rules"] = rules
	}

	root := map[string]any{
		"log":       map[string]any{"loglevel": logLevel},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routing,
	}
	return json.MarshalIndent(root, "", "  ")
}

func LoadConfigFile(path string) (*parsedConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadConfigBytes(data)
}

func LoadConfigBytes(data []byte) (*parsedConfig, error) {
	var raw rawRootConfig
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse mieru config json: %w", err)
	}

	// Detect official standalone mita server_config.json format when inbounds[] is absent.
	if len(raw.Inbounds) == 0 {
		pbs := raw.PortBindings
		if len(pbs) == 0 {
			pbs = raw.PortBindingsAlt
		}
		if len(pbs) > 0 {
			adv := raw.AdvancedSettings
			if adv == nil {
				adv = raw.AdvancedAlt
			}
			tp := raw.TrafficPattern
			if len(tp) == 0 {
				tp = raw.TrafficPatAlt
			}
			raw.Inbounds = []rawInboundConfig{{
				Tag:              "mieru-in",
				Protocol:         "mieru",
				Listen:           firstNonEmpty(raw.ListenIPAddress, raw.ListenIPAddrAlt),
				PortBindings:     pbs,
				MTU:              raw.MTU,
				TrafficPattern:   tp,
				AdvancedSettings: adv,
				Users:            raw.Users,
			}}
		}
	}

	if len(raw.Inbounds) == 0 {
		return nil, fmt.Errorf("mieru config contains no inbounds or portBindings")
	}

	cfg := &parsedConfig{
		Inbounds:  make([]inboundSpec, 0, len(raw.Inbounds)),
		Outbounds: make(map[string]outboundSpec),
		Routes:    make(map[string]string),
		Final:     "direct",
	}

	seenTags := make(map[string]struct{}, len(raw.Inbounds))
	for i, in := range raw.Inbounds {
		protoName := strings.ToLower(strings.TrimSpace(firstNonEmpty(in.Protocol, in.Type, "mieru")))
		if protoName != "mieru" {
			return nil, fmt.Errorf("inbounds[%d]: mieru driver does not support protocol %q", i, protoName)
		}
		tag := firstNonEmpty(in.Tag, fmt.Sprintf("mieru-%d-in", i))
		if _, dup := seenTags[tag]; dup {
			return nil, fmt.Errorf("duplicate inbound tag %q", tag)
		}
		seenTags[tag] = struct{}{}

		pbBindings, err := parseRawPortBindings(in)
		if err != nil {
			return nil, fmt.Errorf("inbounds[%d] (%s): %w", i, tag, err)
		}
		if _, err := appctlcommon.FlatPortBindings(pbBindings); err != nil {
			return nil, fmt.Errorf("inbounds[%d] (%s) invalid port bindings: %w", i, tag, err)
		}

		tpRaw := in.TrafficPattern
		if len(tpRaw) == 0 {
			tpRaw = in.TrafficPatAlt
		}
		tp, err := parseRawTrafficPattern(tpRaw)
		if err != nil {
			return nil, fmt.Errorf("inbounds[%d] (%s) trafficPattern: %w", i, tag, err)
		}

		idleTimeout := firstNonEmpty(in.TCPIdleTimeout, in.TCPIdleTimeoutAlt)
		userHint := in.UserHintIsMandatory || in.UserHintAlt
		if in.AdvancedSettings != nil {
			if idleTimeout == "" {
				idleTimeout = firstNonEmpty(in.AdvancedSettings.TCPIdleTimeout, in.AdvancedSettings.TCPIdleTimeoutAlt)
			}
			userHint = userHint || in.AdvancedSettings.UserHintIsMandatory || in.AdvancedSettings.UserHintAlt
		}

		users := make([]*appctlpb.User, 0, len(in.Users))
		for _, u := range in.Users {
			name := firstNonEmpty(u.Name, u.Username, u.UUID)
			pass := firstNonEmpty(u.Password, u.UUID)
			hashed := firstNonEmpty(u.HashedPassword, u.HashedAlt)
			if name == "" || (pass == "" && hashed == "") {
				continue
			}
			pbUser := &appctlpb.User{Name: proto.String(name)}
			if hashed != "" {
				pbUser.HashedPassword = proto.String(hashed)
			} else {
				pbUser.Password = proto.String(pass)
			}
			users = append(users, pbUser)
		}

		listen := firstNonEmpty(in.Listen, in.ListenIPAddress)
		if listen == "0.0.0.0" || listen == "::" {
			// Mieru listens on all interfaces when listenIPAddress is empty,
			// or explicitly binds IPv4/IPv6 when specified. Preserve explicit IP.
		}
		if err := appctlcommon.ValidateServerListenIPAddress(listen); err != nil {
			return nil, fmt.Errorf("inbounds[%d] (%s): %w", i, tag, err)
		}

		cfg.Inbounds = append(cfg.Inbounds, inboundSpec{
			Tag:                 tag,
			Listen:              listen,
			PortBindings:        pbBindings,
			MTU:                 in.MTU,
			TrafficPattern:      tp,
			TCPIdleTimeout:      idleTimeout,
			UserHintIsMandatory: userHint,
			Users:               users,
		})
	}

	// Default outbounds always present unless overridden.
	cfg.Outbounds["direct"] = outboundSpec{Tag: "direct", Protocol: "direct"}
	cfg.Outbounds["block"] = outboundSpec{Tag: "block", Protocol: "block"}

	for i, out := range raw.Outbounds {
		protoName := strings.ToLower(strings.TrimSpace(firstNonEmpty(out.Protocol, out.Type)))
		tag := firstNonEmpty(out.Tag, protoName)
		switch protoName {
		case "direct", "freedom":
			cfg.Outbounds[tag] = outboundSpec{Tag: tag, Protocol: "direct"}
		case "block", "blackhole":
			cfg.Outbounds[tag] = outboundSpec{Tag: tag, Protocol: "block"}
		case "shadowsocks", "ss":
			spec := outboundSpec{
				Tag:      tag,
				Protocol: "shadowsocks",
				Server:   out.Server,
				Port:     out.Port,
				Method:   out.Method,
				Password: out.Password,
			}
			if spec.Port == 0 {
				spec.Port = out.ServerPort
			}
			if spec.Server == "" && len(out.Settings) > 0 {
				var ssSettings struct {
					Servers []struct {
						Address  string `json:"address"`
						Port     int    `json:"port"`
						Method   string `json:"method"`
						Password string `json:"password"`
					} `json:"servers"`
				}
				if err := json.Unmarshal(out.Settings, &ssSettings); err == nil && len(ssSettings.Servers) > 0 {
					srv := ssSettings.Servers[0]
					spec.Server = srv.Address
					spec.Port = srv.Port
					spec.Method = srv.Method
					spec.Password = srv.Password
				}
			}
			cfg.Outbounds[tag] = spec
		default:
			return nil, fmt.Errorf("outbounds[%d]: unsupported protocol %q", i, protoName)
		}
	}

	routing := raw.Routing
	if routing == nil {
		routing = raw.Route
	}
	if routing != nil {
		if routing.Final != "" {
			cfg.Final = routing.Final
		}
		for _, r := range routing.Rules {
			outTag := firstNonEmpty(r.OutboundTag, r.Outbound)
			if outTag == "" {
				continue
			}
			for _, inTag := range append(r.InboundTag, r.Inbound...) {
				if inTag != "" {
					cfg.Routes[inTag] = outTag
				}
			}
		}
	}

	return cfg, nil
}

func parseRawPortBindings(in rawInboundConfig) ([]*appctlpb.PortBinding, error) {
	rawList := in.PortBindings
	if len(rawList) == 0 {
		rawList = in.PortBindingsAlt
	}
	if len(rawList) == 0 {
		pr := firstNonEmpty(in.PortRange, in.PortRangeAlt)
		tr := strings.ToUpper(firstNonEmpty(in.Transport, "TCP"))
		if pr != "" {
			rawList = []rawPortBinding{{PortRange: pr, Protocol: tr}}
		} else if in.Port > 0 {
			rawList = []rawPortBinding{{Port: in.Port, Protocol: tr}}
		}
	}
	if len(rawList) == 0 {
		return nil, fmt.Errorf("missing portBindings or port")
	}
	out := make([]*appctlpb.PortBinding, 0, len(rawList))
	for _, b := range rawList {
		protoEnum, err := parseTransportProtocol(b.Protocol)
		if err != nil {
			return nil, err
		}
		pb := &appctlpb.PortBinding{Protocol: protoEnum.Enum()}
		pr := firstNonEmpty(b.PortRange, b.PortRangeAlt)
		if pr != "" {
			pb.PortRange = proto.String(pr)
		} else if b.Port > 0 {
			pb.Port = proto.Int32(int32(b.Port))
		} else {
			return nil, fmt.Errorf("portBinding requires port or portRange")
		}
		out = append(out, pb)
	}
	return out, nil
}

func parseTransportProtocol(raw string) (appctlpb.TransportProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "TCP":
		return appctlpb.TransportProtocol_TCP, nil
	case "UDP":
		return appctlpb.TransportProtocol_UDP, nil
	default:
		return appctlpb.TransportProtocol_UNKNOWN_TRANSPORT_PROTOCOL, fmt.Errorf("unsupported transport protocol %q", raw)
	}
}

func parseRawTrafficPattern(raw json.RawMessage) (*appctlpb.TrafficPattern, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return nil, err
		}
		encoded = strings.TrimSpace(encoded)
		if encoded == "" {
			return nil, nil
		}
		return trafficpattern.Decode(encoded)
	}
	tp := &appctlpb.TrafficPattern{}
	if err := protojson.Unmarshal(raw, tp); err != nil {
		return nil, err
	}
	return tp, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
