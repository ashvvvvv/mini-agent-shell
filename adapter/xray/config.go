package xray

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const (
	defaultAPIAddr       = "127.0.0.1:10085"
	defaultInboundTag    = "vless-in"
	egressTagPrefix      = "mini-agent-shell-"
	sharedEgressOutTag   = "mini-agent-shell-egress"
	sharedEgressRuleTag  = "mini-agent-shell-egress-rule"
	userEgressOutPrefix  = "mini-agent-shell-u-"
	userEgressRulePrefix = "mini-agent-shell-r-"
)

// inboundMeta captures protocol metadata discovered from `xray api lsi` and/or
// an optional `-config` JSON file so `xray api adu` payloads match the live inbound.
type inboundMeta struct {
	Tag          string
	Protocol     string // "vless", "vmess", "trojan", "shadowsocks", "shadowsocks2022"
	Port         int
	Flow         string
	FlowExplicit bool
	Decryption   string
	Method       string
	ServerKey    string
	Network      string // e.g. "tcp", "raw", "ws", "websocket", "grpc", "xhttp", "splithttp", "httpupgrade"
	IsReality    bool
}

// isVisionCapableNetwork reports whether an Xray transport network supports
// XTLS Vision (xtls-rprx-vision). Only raw TCP ("", "tcp", "raw") supports it;
// framed transports such as ws, grpc, xhttp, splithttp, httpupgrade, and mkcp do not.
func isVisionCapableNetwork(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "raw":
		return true
	default:
		return false
	}
}

// MarshalConfigIR renders a core-agnostic ConfigIR into an official Xray JSON
// configuration with gRPC API (`HandlerService`, `StatsService`, `RoutingService`)
// and per-user traffic stats policy enabled.
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	if len(ir.Inbounds) == 0 {
		return nil, fmt.Errorf("config IR has no inbounds")
	}

	logLevel := strings.TrimSpace(ir.LogLevel)
	if logLevel == "" {
		logLevel = "warning"
	}

	inbounds := make([]map[string]any, 0, len(ir.Inbounds))
	for _, in := range ir.Inbounds {
		rendered, err := marshalInboundIR(in)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, rendered)
	}

	outbounds, err := marshalOutboundsIR(ir.Outbounds, ir.FinalOutbound)
	if err != nil {
		return nil, err
	}

	rules := make([]map[string]any, 0, len(ir.Routes))
	for _, r := range ir.Routes {
		if strings.TrimSpace(r.InboundTag) == "" || strings.TrimSpace(r.OutboundTag) == "" {
			continue
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{r.InboundTag},
			"outboundTag": r.OutboundTag,
		})
	}

	for _, relay := range ir.LocalRelays {
		inbounds = append(inbounds, map[string]any{"tag": relay.Tag, "protocol": "socks", "listen": "127.0.0.1", "port": relay.Port, "settings": map[string]any{"auth": "password", "accounts": []map[string]string{{"user": relay.Username, "pass": relay.Password}}, "udp": true, "ip": "127.0.0.1"}})
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{relay.Tag}, "outboundTag": relay.OutboundTag})
	}
	root := map[string]any{
		"log": map[string]any{
			"loglevel": logLevel,
		},
		"api": map[string]any{
			"tag":      "api",
			"listen":   firstNonEmpty(ir.APIAddr, defaultAPIAddr),
			"services": []string{"HandlerService", "StatsService", "RoutingService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":    false,
				"statsInboundDownlink":  false,
				"statsOutboundUplink":   false,
				"statsOutboundDownlink": false,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}

	return json.MarshalIndent(root, "", "  ")
}

func marshalInboundIR(in core.InboundIR) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if proto != "vless" {
		return nil, fmt.Errorf("xray adapter MarshalConfig only generates vless inbounds, got %q", in.Protocol)
	}
	if in.Port <= 0 || in.Port > 65535 {
		return nil, fmt.Errorf("vless inbound %q has invalid port %d", in.Tag, in.Port)
	}
	tag := strings.TrimSpace(in.Tag)
	if tag == "" {
		tag = defaultInboundTag
	}
	listen := core.DefaultListen(strings.TrimSpace(in.Listen))
	decryption := strings.TrimSpace(in.Decryption)
	if decryption == "" {
		decryption = "none"
	}

	settings := map[string]any{
		"clients":    []any{},
		"decryption": decryption,
	}
	if strings.TrimSpace(in.Flow) != "" {
		settings["flow"] = strings.TrimSpace(in.Flow)
	}

	streamSettings := map[string]any{
		"network": "tcp",
	}
	if in.Reality != nil {
		serverNames := in.Reality.ServerNames
		if len(serverNames) == 0 && in.Reality.ServerName != "" {
			serverNames = []string{in.Reality.ServerName}
		}
		shortIDs := in.Reality.ShortIDs
		if len(shortIDs) == 0 {
			shortIDs = []string{""}
		}
		dest := in.Reality.Dest
		if dest == "" && in.Reality.HandshakeHost != "" {
			port := in.Reality.HandshakePort
			if port <= 0 {
				port = 443
			}
			dest = net.JoinHostPort(in.Reality.HandshakeHost, strconv.Itoa(port))
		}
		rs := map[string]any{
			"show":        false,
			"dest":        dest,
			"xver":        in.Reality.Xver,
			"serverNames": serverNames,
			"privateKey":  in.Reality.PrivateKey,
			"shortIds":    shortIDs,
		}
		if strings.TrimSpace(in.Reality.Mldsa65Seed) != "" {
			rs["mldsa65Seed"] = strings.TrimSpace(in.Reality.Mldsa65Seed)
		}
		streamSettings["security"] = "reality"
		streamSettings["realitySettings"] = rs
	} else if in.TLS != nil {
		tlsSettings := map[string]any{
			"certificates": []map[string]any{
				{
					"certificateFile": in.TLS.CertPath,
					"keyFile":         in.TLS.KeyPath,
				},
			},
		}
		if in.TLS.ServerName != "" {
			tlsSettings["serverName"] = in.TLS.ServerName
		}
		if len(in.TLS.ALPN) > 0 {
			tlsSettings["alpn"] = in.TLS.ALPN
		}
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = tlsSettings
	}

	obj := map[string]any{
		"tag":            tag,
		"listen":         listen,
		"port":           in.Port,
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
			"routeOnly":    true,
		},
	}
	if len(in.CoreOverride) > 0 {
		clean, err := core.SanitizeCoreOverride(in.CoreOverride)
		if err != nil {
			return nil, err
		}
		var overrideHasFlow bool
		if os, ok := clean["settings"].(map[string]any); ok {
			_, overrideHasFlow = os["flow"]
		}
		obj = core.DeepMergeMap(obj, clean)
		st, _ := obj["settings"].(map[string]any)
		if st == nil {
			st = map[string]any{}
		}
		if ss, ok := obj["streamSettings"].(map[string]any); ok {
			if netName, _ := ss["network"].(string); !isVisionCapableNetwork(netName) && !overrideHasFlow {
				delete(st, "flow")
			}
		}
		st["clients"] = []any{}
		if dec, _ := st["decryption"].(string); strings.TrimSpace(dec) == "" {
			st["decryption"] = decryption
		}
		obj["settings"] = st
		obj["tag"] = tag
		obj["listen"] = listen
		obj["port"] = in.Port
		obj["protocol"] = "vless"
	}
	return obj, nil
}

func marshalOutboundsIR(outbounds []core.OutboundIR, finalTag string) ([]map[string]any, error) {
	if len(outbounds) == 0 {
		return []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
		}, nil
	}

	// Xray uses the first outbound as the default fallback when no routing rule
	// matches, so promote FinalOutbound to index 0 when specified.
	ordered := make([]core.OutboundIR, 0, len(outbounds))
	if finalTag != "" {
		for _, ob := range outbounds {
			if ob.Tag == finalTag {
				ordered = append(ordered, ob)
			}
		}
	}
	for _, ob := range outbounds {
		if finalTag != "" && ob.Tag == finalTag {
			continue
		}
		ordered = append(ordered, ob)
	}

	out := make([]map[string]any, 0, len(ordered))
	for _, ob := range ordered {
		switch strings.ToLower(strings.TrimSpace(ob.Protocol)) {
		case "direct", "freedom":
			out = append(out, map[string]any{
				"tag":      ob.Tag,
				"protocol": "freedom",
			})
		case "block", "blackhole":
			out = append(out, map[string]any{
				"tag":      ob.Tag,
				"protocol": "blackhole",
			})
		case "shadowsocks", "ss":
			if ob.Server == "" || ob.Port <= 0 || ob.Method == "" || ob.Password == "" {
				return nil, fmt.Errorf("shadowsocks outbound %q requires server, port, method, and password", ob.Tag)
			}
			out = append(out, map[string]any{
				"tag":      ob.Tag,
				"protocol": "shadowsocks",
				"settings": map[string]any{
					"servers": []map[string]any{
						{
							"address":  ob.Server,
							"port":     ob.Port,
							"method":   ob.Method,
							"password": ob.Password,
						},
					},
				},
			})
		case "socks5", "socks":
			if ob.Server == "" || ob.Port <= 0 {
				return nil, fmt.Errorf("socks5 outbound %q requires server and port", ob.Tag)
			}
			srv := map[string]any{
				"address": ob.Server,
				"port":    ob.Port,
			}
			if ob.Username != "" || ob.Password != "" {
				srv["users"] = []map[string]any{
					{
						"user": ob.Username,
						"pass": ob.Password,
					},
				}
			}
			out = append(out, map[string]any{
				"tag":      ob.Tag,
				"protocol": "socks",
				"settings": map[string]any{
					"servers": []map[string]any{srv},
				},
			})
		default:
			return nil, fmt.Errorf("unsupported xray outbound protocol %q", ob.Protocol)
		}
	}
	return out, nil
}

type configFileMeta struct {
	APIAddr  string
	Inbounds map[string]inboundMeta
}

// parseConfigFileMeta extracts API listen address and per-inbound protocol
// metadata from an optional static Xray JSON config file.
func parseConfigFileMeta(raw []byte) (configFileMeta, error) {
	objBytes, err := extractJSONObject(raw)
	if err != nil {
		return configFileMeta{}, err
	}
	var root struct {
		API struct {
			Tag    string `json:"tag"`
			Listen string `json:"listen"`
		} `json:"api"`
		Inbounds []struct {
			Tag      string          `json:"tag"`
			Listen   string          `json:"listen"`
			Port     json.RawMessage `json:"port"`
			Protocol string          `json:"protocol"`
			Settings struct {
				Flow       string `json:"flow"`
				Decryption string `json:"decryption"`
				Method     string `json:"method"`
				Password   string `json:"password"`
				Clients    []struct {
					Flow   string `json:"flow"`
					Method string `json:"method"`
				} `json:"clients"`
			} `json:"settings"`
			StreamSettings struct {
				Network  string `json:"network"`
				Security string `json:"security"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(objBytes, &root); err != nil {
		return configFileMeta{}, fmt.Errorf("parse xray config json: %w", err)
	}

	meta := configFileMeta{
		APIAddr:  strings.TrimSpace(root.API.Listen),
		Inbounds: make(map[string]inboundMeta),
	}
	apiTag := strings.TrimSpace(root.API.Tag)

	for _, in := range root.Inbounds {
		proto := strings.ToLower(strings.TrimSpace(in.Protocol))
		port := parsePortRaw(in.Port)
		isAPIInbound := (apiTag != "" && in.Tag == apiTag) || (apiTag == "" && strings.EqualFold(in.Tag, "api"))
		if proto == "dokodemo-door" || isAPIInbound {
			if isAPIInbound && meta.APIAddr == "" && port > 0 {
				listen := strings.TrimSpace(in.Listen)
				if listen == "" {
					listen = "127.0.0.1"
				}
				meta.APIAddr = net.JoinHostPort(listen, strconv.Itoa(port))
			}
			continue
		}
		if strings.TrimSpace(in.Tag) == "" {
			continue
		}
		normProto := normalizeProtocolName(proto, in.Settings.Method)
		if normProto == "" {
			continue
		}
		flow := strings.TrimSpace(in.Settings.Flow)
		if flow == "" {
			for _, c := range in.Settings.Clients {
				if strings.TrimSpace(c.Flow) != "" {
					flow = strings.TrimSpace(c.Flow)
					break
				}
			}
		}
		flowExplicit := flow != ""
		method := strings.TrimSpace(in.Settings.Method)
		if method == "" {
			for _, c := range in.Settings.Clients {
				if strings.TrimSpace(c.Method) != "" {
					method = strings.TrimSpace(c.Method)
					break
				}
			}
		}
		network := strings.TrimSpace(in.StreamSettings.Network)
		isReality := strings.EqualFold(strings.TrimSpace(in.StreamSettings.Security), "reality")
		decryption := strings.TrimSpace(in.Settings.Decryption)
		if normProto == "vless" && flow == "" && isReality && isVisionCapableNetwork(network) {
			flow = "xtls-rprx-vision"
		}
		meta.Inbounds[in.Tag] = inboundMeta{
			Tag:          in.Tag,
			Protocol:     normProto,
			Port:         port,
			Flow:         flow,
			FlowExplicit: flowExplicit,
			Decryption:   decryption,
			Method:       method,
			ServerKey:    strings.TrimSpace(in.Settings.Password),
			Network:      network,
			IsReality:    isReality,
		}
	}
	return meta, nil
}

func normalizeProtocolName(proto, method string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless":
		return "vless"
	case "vmess":
		return "vmess"
	case "trojan":
		return "trojan"
	case "shadowsocks":
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(method)), "2022-") {
			return "shadowsocks2022"
		}
		return "shadowsocks"
	case "shadowsocks2022", "shadowsocks_2022":
		return "shadowsocks2022"
	default:
		return ""
	}
}

func parsePortRaw(raw json.RawMessage) int {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 && n <= 65535 {
		return n
	}
	s = strings.Trim(s, `"`)
	if idx := strings.IndexAny(s, "-,"); idx > 0 {
		s = s[:idx]
	}
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 && n <= 65535 {
		return n
	}
	return 0
}

// parseListInboundsJSON parses the JSON output of `xray api lsi` and discovers
// all live user-facing proxy inbounds (skipping internal API/dokodemo inbounds).
func parseListInboundsJSON(raw []byte) ([]inboundMeta, error) {
	objBytes, err := extractJSONObject(raw)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Inbounds []struct {
			Tag               string          `json:"tag"`
			ReceiverSettings  json.RawMessage `json:"receiverSettings"`
			ReceiverSettings2 json.RawMessage `json:"receiver_settings"`
			ProxySettings     json.RawMessage `json:"proxySettings"`
			ProxySettings2    json.RawMessage `json:"proxy_settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(objBytes, &resp); err != nil {
		return nil, fmt.Errorf("parse xray lsi json: %w", err)
	}

	out := make([]inboundMeta, 0, len(resp.Inbounds))
	for _, item := range resp.Inbounds {
		tag := strings.TrimSpace(item.Tag)
		if tag == "" || strings.EqualFold(tag, "api") {
			continue
		}
		psRaw := item.ProxySettings
		if len(psRaw) == 0 {
			psRaw = item.ProxySettings2
		}
		rsRaw := item.ReceiverSettings
		if len(rsRaw) == 0 {
			rsRaw = item.ReceiverSettings2
		}

		var ps struct {
			TypedMessage string `json:"_TypedMessage_"`
			Decryption   string `json:"decryption"`
			Method       string `json:"method"`
			Key          string `json:"key"`
			Clients      []struct {
				Account struct {
					Flow string `json:"flow"`
				} `json:"account"`
			} `json:"clients"`
			Users []struct {
				Account struct {
					Flow       string `json:"flow"`
					CipherType string `json:"cipherType"`
				} `json:"account"`
			} `json:"users"`
		}
		if len(psRaw) > 0 {
			_ = json.Unmarshal(psRaw, &ps)
		}

		proto := detectProtocolFromTypedMessage(ps.TypedMessage)
		if proto == "" || proto == "dokodemo" {
			continue
		}

		var port int
		var network string
		var isReality bool
		if len(rsRaw) > 0 {
			var rs struct {
				PortList       json.RawMessage `json:"portList"`
				PortRange      json.RawMessage `json:"port_range"`
				StreamSettings struct {
					ProtocolName     string `json:"protocolName"`
					TransportName    string `json:"transportName"`
					Network          string `json:"network"`
					SecurityType     string `json:"securityType"`
					SecuritySettings []struct {
						TypedMessage string `json:"_TypedMessage_"`
					} `json:"securitySettings"`
				} `json:"streamSettings"`
			}
			_ = json.Unmarshal(rsRaw, &rs)
			port = parsePortRaw(rs.PortList)
			if port == 0 {
				port = parsePortRaw(rs.PortRange)
			}
			network = firstNonEmpty(rs.StreamSettings.ProtocolName, rs.StreamSettings.TransportName, rs.StreamSettings.Network)
			if strings.Contains(strings.ToLower(rs.StreamSettings.SecurityType), "reality") {
				isReality = true
			}
			for _, ss := range rs.StreamSettings.SecuritySettings {
				if strings.Contains(strings.ToLower(ss.TypedMessage), "reality") {
					isReality = true
				}
			}
		}

		meta := inboundMeta{
			Tag:        tag,
			Protocol:   proto,
			Port:       port,
			Decryption: strings.TrimSpace(ps.Decryption),
			Method:     strings.TrimSpace(ps.Method),
			ServerKey:  strings.TrimSpace(ps.Key),
			Network:    network,
			IsReality:  isReality,
		}
		for _, c := range ps.Clients {
			if strings.TrimSpace(c.Account.Flow) != "" {
				meta.Flow = strings.TrimSpace(c.Account.Flow)
				meta.FlowExplicit = true
				break
			}
		}
		if meta.Flow == "" {
			for _, u := range ps.Users {
				if strings.TrimSpace(u.Account.Flow) != "" {
					meta.Flow = strings.TrimSpace(u.Account.Flow)
					meta.FlowExplicit = true
					break
				}
			}
		}
		if proto == "vless" && meta.Flow == "" && meta.IsReality && isVisionCapableNetwork(meta.Network) {
			meta.Flow = "xtls-rprx-vision"
		}
		if proto == "shadowsocks" && meta.Method == "" {
			for _, u := range ps.Users {
				if m := xrayCipherEnumToName(u.Account.CipherType); m != "" {
					meta.Method = m
					break
				}
			}
		}
		out = append(out, meta)
	}
	return out, nil
}

func detectProtocolFromTypedMessage(t string) string {
	lower := strings.ToLower(strings.TrimSpace(t))
	switch {
	case strings.Contains(lower, "dokodemo"):
		return "dokodemo"
	case strings.Contains(lower, "vless"):
		return "vless"
	case strings.Contains(lower, "vmess"):
		return "vmess"
	case strings.Contains(lower, "trojan"):
		return "trojan"
	case strings.Contains(lower, "shadowsocks_2022"):
		return "shadowsocks2022"
	case strings.Contains(lower, "shadowsocks"):
		return "shadowsocks"
	default:
		return ""
	}
}

func xrayCipherEnumToName(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "AES_128_GCM":
		return "aes-128-gcm"
	case "AES_256_GCM":
		return "aes-256-gcm"
	case "CHACHA20_POLY1305":
		return "chacha20-poly1305"
	case "XCHACHA20_POLY1305":
		return "xchacha20-poly1305"
	default:
		return ""
	}
}

type liveInboundUser struct {
	Flow       string
	ID         string
	Password   string
	Key        string
	HasAccount bool
}

// parseInboundUsersJSON parses the JSON output of `xray api inbounduser -tag=...`
// and returns a map of live email -> liveInboundUser (including account fields when present).
func parseInboundUsersJSON(raw []byte) (map[string]liveInboundUser, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return map[string]liveInboundUser{}, nil
	}
	objBytes, err := extractJSONObject(trimmed)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Users []struct {
			Email   string          `json:"email"`
			Account json.RawMessage `json:"account"`
		} `json:"users"`
	}
	if err := json.Unmarshal(objBytes, &resp); err != nil {
		return nil, fmt.Errorf("parse xray inbounduser json: %w", err)
	}
	out := make(map[string]liveInboundUser, len(resp.Users))
	for _, u := range resp.Users {
		if u.Email == "" {
			continue
		}
		var info liveInboundUser
		accRaw := bytes.TrimSpace(u.Account)
		if len(accRaw) > 0 && !bytes.Equal(accRaw, []byte("null")) {
			info.HasAccount = true
			var acc struct {
				Flow     string `json:"flow"`
				ID       string `json:"id"`
				Password string `json:"password"`
				Key      string `json:"key"`
			}
			if err := json.Unmarshal(accRaw, &acc); err == nil {
				info.Flow = strings.TrimSpace(acc.Flow)
				info.ID = strings.TrimSpace(acc.ID)
				info.Password = acc.Password
				info.Key = acc.Key
			}
		}
		out[u.Email] = info
	}
	return out, nil
}

func liveUserCredentialMismatch(meta inboundMeta, existing liveInboundUser, desired panelapi.User) bool {
	if !existing.HasAccount {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(meta.Protocol)) {
	case "vless", "vmess":
		wantID := strings.TrimSpace(desired.UUID)
		return existing.ID != "" && wantID != "" && !strings.EqualFold(existing.ID, wantID)
	case "trojan", "shadowsocks":
		wantPass := firstNonEmpty(desired.Password, desired.UUID)
		return existing.Password != "" && wantPass != "" && existing.Password != wantPass
	case "shadowsocks2022":
		wantKey := firstNonEmpty(desired.Password, desired.UUID)
		liveKey := firstNonEmpty(existing.Key, existing.Password)
		return liveKey != "" && wantKey != "" && liveKey != wantKey
	default:
		return false
	}
}

// parseInboundUserCountJSON parses the JSON output of
// `xray api inboundusercount -tag=...`. Proto3 JSON omits zero-valued fields,
// so `{}` (or empty output) represents 0 live users.
func parseInboundUserCountJSON(raw []byte) (int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return 0, nil
	}
	objBytes, err := extractJSONObject(trimmed)
	if err != nil {
		return 0, err
	}
	var resp struct {
		Count flexInt64 `json:"count"`
	}
	if err := json.Unmarshal(objBytes, &resp); err != nil {
		return 0, fmt.Errorf("parse xray inboundusercount json: %w", err)
	}
	if resp.Count < 0 {
		return 0, fmt.Errorf("parse xray inboundusercount json: negative count %d", resp.Count)
	}
	return int(resp.Count), nil
}

// parseListRulesJSON parses `xray api lsrules` and returns all ruleTags matching prefix.
func parseListRulesJSON(raw []byte, prefix string) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return nil, nil
	}
	objBytes, err := extractJSONObject(trimmed)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Rules []struct {
			RuleTag string `json:"ruleTag"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(objBytes, &resp); err != nil {
		return nil, fmt.Errorf("parse xray lsrules json: %w", err)
	}
	var tags []string
	for _, r := range resp.Rules {
		if r.RuleTag != "" && (prefix == "" || strings.HasPrefix(r.RuleTag, prefix)) {
			tags = append(tags, r.RuleTag)
		}
	}
	return tags, nil
}

// parseListOutboundsJSON parses `xray api lso` and returns all outbound tags matching prefix.
func parseListOutboundsJSON(raw []byte, prefix string) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return nil, nil
	}
	objBytes, err := extractJSONObject(trimmed)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(objBytes, &resp); err != nil {
		return nil, fmt.Errorf("parse xray lso json: %w", err)
	}
	var tags []string
	for _, o := range resp.Outbounds {
		if o.Tag != "" && (prefix == "" || strings.HasPrefix(o.Tag, prefix)) {
			tags = append(tags, o.Tag)
		}
	}
	return tags, nil
}

// buildAddUsersPayload builds a minimal Xray JSON config snippet accepted by
// `xray api adu` to hot-add a batch of users to a single inbound.
func buildAddUsersPayload(meta inboundMeta, users []panelapi.User, emailFn func(panelapi.User) string) ([]byte, error) {
	port := meta.Port
	if port <= 0 {
		port = 443
	}
	proto := meta.Protocol
	if proto == "" {
		proto = "vless"
	}

	var settings map[string]any
	var xrayProto string
	switch proto {
	case "vless":
		xrayProto = "vless"
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			id := strings.TrimSpace(u.UUID)
			email := emailFn(u)
			if id == "" || email == "" {
				continue
			}
			c := map[string]any{
				"id":    id,
				"email": email,
				"level": 0,
			}
			if meta.Flow != "" {
				c["flow"] = meta.Flow
			}
			clients = append(clients, c)
		}
		if len(clients) == 0 {
			return nil, nil
		}
		// Always emit decryption="none" for `adu` snippet: `adu` only extracts
		// parsed clients and `VLessInboundConfig.Build()` requires a valid
		// decryption string (live protobuf decryption may have its prefix stripped).
		settings = map[string]any{
			"decryption": "none",
			"clients":    clients,
		}
	case "vmess":
		xrayProto = "vmess"
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			id := strings.TrimSpace(u.UUID)
			email := emailFn(u)
			if id == "" || email == "" {
				continue
			}
			clients = append(clients, map[string]any{
				"id":    id,
				"email": email,
				"level": 0,
			})
		}
		if len(clients) == 0 {
			return nil, nil
		}
		settings = map[string]any{"clients": clients}
	case "trojan":
		xrayProto = "trojan"
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			pass := firstNonEmpty(u.Password, u.UUID)
			email := emailFn(u)
			if pass == "" || email == "" {
				continue
			}
			clients = append(clients, map[string]any{
				"password": pass,
				"email":    email,
				"level":    0,
			})
		}
		if len(clients) == 0 {
			return nil, nil
		}
		settings = map[string]any{"clients": clients}
	case "shadowsocks":
		xrayProto = "shadowsocks"
		method := meta.Method
		if method == "" {
			method = "aes-256-gcm"
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			pass := firstNonEmpty(u.Password, u.UUID)
			email := emailFn(u)
			if pass == "" || email == "" {
				continue
			}
			clients = append(clients, map[string]any{
				"method":   method,
				"password": pass,
				"email":    email,
				"level":    0,
			})
		}
		if len(clients) == 0 {
			return nil, nil
		}
		settings = map[string]any{"clients": clients}
	case "shadowsocks2022":
		xrayProto = "shadowsocks"
		method := meta.Method
		if method == "" {
			method = "2022-blake3-aes-128-gcm"
		}
		clients := make([]map[string]any, 0, len(users))
		for _, u := range users {
			pass := firstNonEmpty(u.Password, u.UUID)
			email := emailFn(u)
			if pass == "" || email == "" {
				continue
			}
			clients = append(clients, map[string]any{
				"password": pass,
				"email":    email,
				"level":    0,
			})
		}
		if len(clients) == 0 {
			return nil, nil
		}
		settings = map[string]any{
			"method":   method,
			"password": meta.ServerKey,
			"clients":  clients,
		}
	default:
		return nil, fmt.Errorf("unsupported xray inbound protocol %q for adu", proto)
	}

	payload := map[string]any{
		"inbounds": []map[string]any{
			{
				"tag":      meta.Tag,
				"port":     port,
				"protocol": xrayProto,
				"settings": settings,
			},
		},
	}
	return json.Marshal(payload)
}

type socksOutboundSpec struct {
	Tag      string
	Host     string
	Port     int
	Username string
	Password string
}

func buildAddOutboundsPayload(specs []socksOutboundSpec) ([]byte, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	outs := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		server := map[string]any{
			"address": s.Host,
			"port":    s.Port,
		}
		if s.Username != "" && s.Password != "" {
			server["users"] = []map[string]any{
				{
					"user": s.Username,
					"pass": s.Password,
				},
			}
		}
		outs = append(outs, map[string]any{
			"tag":      s.Tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []map[string]any{server},
			},
		})
	}
	return json.Marshal(map[string]any{"outbounds": outs})
}

type routeRuleSpec struct {
	RuleTag     string
	InboundTags []string
	Users       []string
	OutboundTag string
}

func buildAddRulesPayload(specs []routeRuleSpec) ([]byte, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	rules := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		r := map[string]any{
			"type":        "field",
			"ruleTag":     s.RuleTag,
			"inboundTag":  s.InboundTags,
			"outboundTag": s.OutboundTag,
		}
		if len(s.Users) > 0 {
			r["user"] = s.Users
		}
		rules = append(rules, r)
	}
	return json.Marshal(map[string]any{
		"routing": map[string]any{
			"rules": rules,
		},
	})
}

func egressUserKeyHash(email string) string {
	sum := sha256.Sum256([]byte(email))
	return hex.EncodeToString(sum[:8])
}

func egressUserOutboundTag(email string) string {
	return userEgressOutPrefix + egressUserKeyHash(email)
}

func egressUserRuleTag(email string) string {
	return userEgressRulePrefix + egressUserKeyHash(email)
}

// extractJSONObject locates the first balanced top-level JSON object in raw
// output, tolerating any leading/trailing CLI text printed by `xray`.
func extractJSONObject(raw []byte) ([]byte, error) {
	start := bytes.IndexByte(raw, '{')
	if start < 0 {
		return nil, fmt.Errorf("no JSON object found in xray output")
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(raw); i++ {
		c := raw[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return raw[start : i+1], nil
			}
		}
	}
	return nil, fmt.Errorf("unterminated JSON object in xray output")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
