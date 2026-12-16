package singbox

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const (
	defaultConfigPath   = "/etc/sing-box/config.json"
	defaultInboundTag   = "vless-in"
	egressTagPrefix     = "mini-agent-shell-"
	sharedEgressOutTag  = "mini-agent-shell-egress"
	userEgressOutPrefix = "mini-agent-shell-u-"
)

type inboundMeta struct {
	Tag             string
	Type            string // vless, hysteria2, vmess, trojan, shadowsocks, tuic, anytls, socks, http, mixed
	Flow            string
	Index           int
	HasUsers        bool
	FramedTransport bool
}

type parsedConfigMeta struct {
	Inbounds []inboundMeta
}

// MarshalConfigIR renders a core-agnostic ConfigIR into an official sing-box
// v1.11/v1.12+ JSON configuration supporting VLESS+REALITY, Hysteria2, dual-node
// setups, and multi-node topologies with Shadowsocks outbounds.
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	if len(ir.Inbounds) == 0 {
		return nil, fmt.Errorf("config IR has no inbounds")
	}
	logLevel := strings.TrimSpace(ir.LogLevel)
	if logLevel == "" {
		logLevel = "warn"
	} else if logLevel == "warning" {
		logLevel = "warn"
	}

	inbounds := make([]map[string]any, 0, len(ir.Inbounds))
	for _, in := range ir.Inbounds {
		rendered, err := marshalInboundIR(in)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, rendered)
	}

	outbounds, err := marshalOutboundsIR(ir.Outbounds)
	if err != nil {
		return nil, err
	}

	rules := make([]map[string]any, 0, len(ir.Routes)+1)
	for _, r := range ir.Routes {
		inTag := strings.TrimSpace(r.InboundTag)
		outTag := strings.TrimSpace(r.OutboundTag)
		if inTag == "" || outTag == "" {
			continue
		}
		if strings.EqualFold(outTag, "block") {
			rules = append(rules, map[string]any{
				"inbound": []string{inTag},
				"action":  "reject",
			})
			continue
		}
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}

	for _, relay := range ir.LocalRelays {
		inbounds = append(inbounds, map[string]any{"type": "socks", "tag": relay.Tag, "listen": "127.0.0.1", "listen_port": relay.Port, "users": []map[string]string{{"username": relay.Username, "password": relay.Password}}})
		rules = append(rules, map[string]any{"inbound": []string{relay.Tag}, "outbound": relay.OutboundTag})
	}
	route := map[string]any{
		"rules": rules,
	}
	finalTag := strings.TrimSpace(ir.FinalOutbound)
	if strings.EqualFold(finalTag, "block") {
		// Modern sing-box 1.11+ syntax: reject unmatched traffic via final rule
		// instead of deprecated `type: "block"` outbound.
		rules = append(rules, map[string]any{"action": "reject"})
		route["rules"] = rules
		route["final"] = "direct"
	} else {
		if finalTag == "" {
			finalTag = "direct"
		}
		route["final"] = finalTag
	}

	root := map[string]any{
		"log": map[string]any{
			"level":     logLevel,
			"timestamp": true,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     route,
	}

	return json.MarshalIndent(root, "", "  ")
}

func marshalInboundIR(in core.InboundIR) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.Port <= 0 || in.Port > 65535 {
		return nil, fmt.Errorf("sing-box inbound %q has invalid port %d", in.Tag, in.Port)
	}
	listen := core.DefaultListen(strings.TrimSpace(in.Listen))

	switch proto {
	case "vless":
		if dec := strings.TrimSpace(in.Decryption); dec != "" && dec != "none" {
			return nil, fmt.Errorf("sing-box vless inbound does not support custom decryption %q (use -core xray for VLESS Encryption)", dec)
		}
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = defaultInboundTag
		}
		obj := map[string]any{
			"type":        "vless",
			"tag":         tag,
			"listen":      listen,
			"listen_port": in.Port,
			"users":       []any{},
		}
		if in.Reality != nil {
			obj["tls"] = marshalRealityTLSIR(in.Reality)
		} else if in.TLS != nil {
			obj["tls"] = marshalTLSIR(in.TLS)
		}
		return applySingboxInboundOverride(obj, in, "vless", tag, listen)

	case "anytls":
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = "anytls-in"
		}
		obj := map[string]any{
			"type":        "anytls",
			"tag":         tag,
			"listen":      listen,
			"listen_port": in.Port,
			"users":       []any{},
		}
		if len(in.PaddingScheme) > 0 {
			obj["padding_scheme"] = in.PaddingScheme
		}
		if in.Reality != nil {
			obj["tls"] = marshalRealityTLSIR(in.Reality)
		} else if in.TLS != nil {
			obj["tls"] = marshalTLSIR(in.TLS)
		}
		return applySingboxInboundOverride(obj, in, "anytls", tag, listen)

	case "hysteria2", "hysteria", "hy2":
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = "hy2-in"
		}
		obj := map[string]any{
			"type":        "hysteria2",
			"tag":         tag,
			"listen":      listen,
			"listen_port": in.Port,
			"users":       []any{},
		}
		if in.UpMbps > 0 {
			obj["up_mbps"] = in.UpMbps
		}
		if in.DownMbps > 0 {
			obj["down_mbps"] = in.DownMbps
		}
		if in.IgnoreClientBandwidth {
			obj["ignore_client_bandwidth"] = true
		}
		if in.ObfsType != "" && in.ObfsPassword != "" {
			obj["obfs"] = map[string]any{
				"type":     in.ObfsType,
				"password": in.ObfsPassword,
			}
		}
		if in.TLS != nil {
			obj["tls"] = marshalTLSIR(in.TLS)
		}
		return applySingboxInboundOverride(obj, in, "hysteria2", tag, listen)

	default:
		return nil, fmt.Errorf("sing-box adapter MarshalConfig does not support inbound protocol %q", in.Protocol)
	}
}

func applySingboxInboundOverride(obj map[string]any, in core.InboundIR, typ, tag, listen string) (map[string]any, error) {
	if len(in.CoreOverride) == 0 {
		return obj, nil
	}
	clean, err := core.SanitizeCoreOverride(in.CoreOverride)
	if err != nil {
		return nil, err
	}
	obj = core.DeepMergeMap(obj, clean)
	obj["type"] = typ
	obj["tag"] = tag
	obj["listen"] = listen
	obj["listen_port"] = in.Port
	obj["users"] = []any{}
	delete(obj, "detour")
	return obj, nil
}

func marshalRealityTLSIR(r *core.RealityIR) map[string]any {
	serverName := r.ServerName
	if serverName == "" && len(r.ServerNames) > 0 {
		serverName = r.ServerNames[0]
	}
	handshakeHost := r.HandshakeHost
	if handshakeHost == "" {
		handshakeHost = serverName
	}
	handshakePort := r.HandshakePort
	if handshakePort <= 0 {
		handshakePort = 443
	}
	shortIDs := r.ShortIDs
	if len(shortIDs) == 0 {
		shortIDs = []string{""}
	}
	return map[string]any{
		"enabled":     true,
		"server_name": serverName,
		"reality": map[string]any{
			"enabled": true,
			"handshake": map[string]any{
				"server":      handshakeHost,
				"server_port": handshakePort,
			},
			"private_key": r.PrivateKey,
			"short_id":    shortIDs,
		},
	}
}

func marshalTLSIR(t *core.TLSIR) map[string]any {
	m := map[string]any{
		"enabled":          true,
		"certificate_path": t.CertPath,
		"key_path":         t.KeyPath,
	}
	if t.ServerName != "" {
		m["server_name"] = t.ServerName
	}
	if len(t.ALPN) > 0 {
		m["alpn"] = t.ALPN
	}
	return m
}

func marshalOutboundsIR(outbounds []core.OutboundIR) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(outbounds))
	hasDirect := false
	for _, ob := range outbounds {
		switch strings.ToLower(strings.TrimSpace(ob.Protocol)) {
		case "direct", "freedom":
			hasDirect = true
			out = append(out, map[string]any{
				"type": "direct",
				"tag":  ob.Tag,
			})
		case "block", "blackhole":
			// Omitted from outbounds: sing-box 1.11+ uses `action: "reject"` route rules.
			continue
		case "shadowsocks", "ss":
			if ob.Server == "" || ob.Port <= 0 || ob.Method == "" || ob.Password == "" {
				return nil, fmt.Errorf("shadowsocks outbound %q requires server, port, method, and password", ob.Tag)
			}
			item := map[string]any{
				"type":        "shadowsocks",
				"tag":         ob.Tag,
				"server":      ob.Server,
				"server_port": ob.Port,
				"method":      ob.Method,
				"password":    ob.Password,
			}
			if ob.Plugin != "" {
				item["plugin"] = ob.Plugin
			}
			if ob.PluginOpts != "" {
				item["plugin_opts"] = ob.PluginOpts
			}
			out = append(out, item)
		case "socks5", "socks":
			if ob.Server == "" || ob.Port <= 0 {
				return nil, fmt.Errorf("socks5 outbound %q requires server and port", ob.Tag)
			}
			out = append(out, buildSocksOutbound(ob.Tag, ob.Server, ob.Port, ob.Username, ob.Password))
		default:
			return nil, fmt.Errorf("unsupported sing-box outbound protocol %q", ob.Protocol)
		}
	}
	if !hasDirect {
		out = append([]map[string]any{{"type": "direct", "tag": "direct"}}, out...)
	}
	return out, nil
}

func parseSingboxConfig(raw []byte) (map[string]any, parsedConfigMeta, error) {
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, parsedConfigMeta{}, fmt.Errorf("parse sing-box config json: %w", err)
	}
	if cfg == nil {
		return nil, parsedConfigMeta{}, fmt.Errorf("empty sing-box config json")
	}

	meta := parsedConfigMeta{}

	rawInbounds, _ := cfg["inbounds"].([]any)
	for i, item := range rawInbounds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(stringField(m, "type")))
		tag := strings.TrimSpace(stringField(m, "tag"))
		if tag == "" || !isManageableInboundType(typ) {
			continue
		}
		flow := detectVLESSFlow(m, typ)
		framed := false
		if trObj, ok := m["transport"].(map[string]any); ok {
			framed = strings.TrimSpace(stringField(trObj, "type")) != ""
		}
		meta.Inbounds = append(meta.Inbounds, inboundMeta{
			Tag:             tag,
			Type:            typ,
			Flow:            flow,
			Index:           i,
			FramedTransport: framed,
		})
	}
	return cfg, meta, nil
}

func isManageableInboundType(typ string) bool {
	switch typ {
	case "vless", "hysteria2", "vmess", "trojan", "shadowsocks", "tuic", "anytls", "socks", "http", "mixed":
		return true
	default:
		return false
	}
}

func detectVLESSFlow(inb map[string]any, typ string) string {
	if typ != "vless" {
		return ""
	}
	if users, ok := inb["users"].([]any); ok {
		for _, u := range users {
			if um, ok := u.(map[string]any); ok {
				if f := strings.TrimSpace(stringField(um, "flow")); f != "" {
					return f
				}
			}
		}
	}
	// If REALITY is enabled over raw TCP (no framed transport such as ws/grpc/http/httpupgrade)
	// and no explicit flow was present on an empty users list, default to xtls-rprx-vision
	// (matching Xboard VLESS+REALITY subscriptions).
	if trObj, ok := inb["transport"].(map[string]any); ok {
		if trType := strings.TrimSpace(stringField(trObj, "type")); trType != "" {
			return ""
		}
	}
	if tlsObj, ok := inb["tls"].(map[string]any); ok {
		if realityObj, ok := tlsObj["reality"].(map[string]any); ok {
			if enabled, ok := realityObj["enabled"].(bool); ok && enabled {
				return "xtls-rprx-vision"
			}
		}
	}
	return ""
}

func applyHY2Tuning(cfg map[string]any, tuning core.HY2Tuning) {
	if !tuning.Enabled {
		return
	}
	rawInbounds, _ := cfg["inbounds"].([]any)
	for _, item := range rawInbounds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if !strings.EqualFold(stringField(m, "type"), "hysteria2") {
			continue
		}
		if tuning.UpMbps > 0 {
			m["up_mbps"] = tuning.UpMbps
		}
		if tuning.DownMbps > 0 {
			m["down_mbps"] = tuning.DownMbps
		}
		if tuning.IgnoreClientBandwidth {
			m["ignore_client_bandwidth"] = true
		}
	}
}

func cloneConfigMap(src map[string]any) (map[string]any, error) {
	b, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var dst map[string]any
	if err := json.Unmarshal(b, &dst); err != nil {
		return nil, err
	}
	return dst, nil
}

// buildInboundUsers renders panel users into sing-box's protocol-specific `users[]`
// array. When 0 panel users exist, a 256-bit unguessable `__empty_<rand>` placeholder
// is emitted so auth-optional protocols (socks/http/mixed/shadowsocks) stay fail-closed.
func buildInboundUsers(meta inboundMeta, users []panelapi.User, emailFn func(panelapi.User) string) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(users))
	seen := make(map[string]struct{}, len(users))

	for _, u := range users {
		email := emailFn(u)
		if email == "" {
			continue
		}
		if _, dup := seen[email]; dup {
			continue
		}
		seen[email] = struct{}{}

		pass := firstNonEmpty(u.Password, u.UUID)
		uuid := strings.TrimSpace(u.UUID)

		switch meta.Type {
		case "vless":
			if uuid == "" {
				continue
			}
			entry := map[string]any{
				"name": email,
				"uuid": uuid,
			}
			if meta.Flow != "" {
				entry["flow"] = meta.Flow
			}
			out = append(out, entry)
		case "vmess":
			if uuid == "" {
				continue
			}
			out = append(out, map[string]any{
				"name":    email,
				"uuid":    uuid,
				"alterId": 0,
			})
		case "hysteria2", "trojan", "shadowsocks", "anytls":
			if pass == "" {
				continue
			}
			out = append(out, map[string]any{
				"name":     email,
				"password": pass,
			})
		case "tuic":
			if uuid == "" || pass == "" {
				continue
			}
			out = append(out, map[string]any{
				"name":     email,
				"uuid":     uuid,
				"password": pass,
			})
		case "socks", "http", "mixed":
			if pass == "" {
				continue
			}
			out = append(out, map[string]any{
				"username": email,
				"password": pass,
			})
		}
	}

	if len(out) == 0 {
		placeholder, err := buildEmptyPlaceholderUser(meta)
		if err != nil {
			return nil, err
		}
		out = append(out, placeholder)
	}
	return out, nil
}

func buildEmptyPlaceholderUser(meta inboundMeta) (map[string]any, error) {
	var b [40]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, fmt.Errorf("generate placeholder sing-box user: %w", err)
	}
	name := "__empty_" + hex.EncodeToString(b[:8])
	pass := hex.EncodeToString(b[8:40])
	// Format a valid RFC 4122 v4 UUID from random bytes so sing-box UUID validation passes.
	uBytes := b[8:24]
	uBytes[6] = (uBytes[6] & 0x0f) | 0x40
	uBytes[8] = (uBytes[8] & 0x3f) | 0x80
	fakeUUID := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uBytes[0:4], uBytes[4:6], uBytes[6:8], uBytes[8:10], uBytes[10:16])

	switch meta.Type {
	case "vless":
		entry := map[string]any{"name": name, "uuid": fakeUUID}
		if meta.Flow != "" {
			entry["flow"] = meta.Flow
		}
		return entry, nil
	case "vmess":
		return map[string]any{"name": name, "uuid": fakeUUID, "alterId": 0}, nil
	case "tuic":
		return map[string]any{"name": name, "uuid": fakeUUID, "password": pass}, nil
	case "socks", "http", "mixed":
		return map[string]any{"username": name, "password": pass}, nil
	default:
		return map[string]any{"name": name, "password": pass}, nil
	}
}

// stripManagedEgress removes all `mini-agent-shell-*` outbounds and route rules
// from cfg in-place so repeated renders are idempotent and Close() cleanly detaches.
func stripManagedEgress(cfg map[string]any) {
	if rawOuts, ok := cfg["outbounds"].([]any); ok {
		kept := make([]any, 0, len(rawOuts))
		for _, item := range rawOuts {
			if m, ok := item.(map[string]any); ok {
				if strings.HasPrefix(stringField(m, "tag"), egressTagPrefix) {
					continue
				}
			}
			kept = append(kept, item)
		}
		cfg["outbounds"] = kept
	}
	if route, ok := cfg["route"].(map[string]any); ok {
		if rawRules, ok := route["rules"].([]any); ok {
			kept := make([]any, 0, len(rawRules))
			for _, item := range rawRules {
				if m, ok := item.(map[string]any); ok {
					if strings.HasPrefix(stringField(m, "outbound"), egressTagPrefix) {
						continue
					}
				}
				kept = append(kept, item)
			}
			route["rules"] = kept
		}
	}
}

type egressUserTarget struct {
	InboundTag string
	Email      string
}

// injectEgressIntoConfig appends shell SOCKS5 outbound(s) and inserts matching
// route rules right after any leading non-routing and security deny rules.
// It refuses takeover if an existing forwarding rule ahead of the insertion
// point could match managed inbounds and silently bypass egress accounting (R-01).
func injectEgressIntoConfig(cfg map[string]any, ep *core.EgressEndpoint, managedTags []string, perUserTargets []egressUserTarget) error {
	if ep == nil || ep.Host == "" || ep.Port <= 0 {
		return nil
	}
	stripManagedEgress(cfg)

	route, ok := cfg["route"].(map[string]any)
	if !ok || route == nil {
		route = map[string]any{}
		cfg["route"] = route
	}
	existingRules, _ := route["rules"].([]any)

	// Preserve ALL pre-routing & security deny rules (sniff / resolve / hijack-dns /
	// non-catch-all reject / block) strictly BEFORE our injected egress rules so
	// egress takeover can NEVER bypass existing private-IP or ACL blocks (H-02),
	// AND verify no preceding forwarding rule can divert managed-inbound traffic
	// around our accounting egress hub (R-01).
	insertIdx := findEgressRuleInsertIndex(existingRules)
	if err := validateRulesForEgressAccounting(existingRules, insertIdx, managedTags); err != nil {
		return err
	}

	rawOuts, _ := cfg["outbounds"].([]any)
	newRules := make([]any, 0)

	if ep.UserPassthrough {
		seenEmail := make(map[string]struct{}, len(perUserTargets))
		for _, t := range perUserTargets {
			if t.Email == "" {
				continue
			}
			if _, dup := seenEmail[t.Email]; dup {
				continue
			}
			seenEmail[t.Email] = struct{}{}
			outTag := egressUserOutboundTag(t.Email)
			rawOuts = append(rawOuts, buildSocksOutbound(outTag, ep.Host, ep.Port, t.Email, ep.Password))
			newRules = append(newRules, map[string]any{
				"inbound":   []string{t.InboundTag},
				"auth_user": []string{t.Email},
				"outbound":  outTag,
			})
		}
	} else {
		rawOuts = append(rawOuts, buildSocksOutbound(sharedEgressOutTag, ep.Host, ep.Port, ep.Username, ep.Password))
		newRules = append(newRules, map[string]any{
			"inbound":  append([]string(nil), managedTags...),
			"outbound": sharedEgressOutTag,
		})
	}
	cfg["outbounds"] = rawOuts

	merged := make([]any, 0, len(existingRules)+len(newRules))
	merged = append(merged, existingRules[:insertIdx]...)
	merged = append(merged, newRules...)
	merged = append(merged, existingRules[insertIdx:]...)
	route["rules"] = merged
	return nil
}

// validateConfigForEgressAccounting checks cfg's route.rules (after ignoring any
// existing mini-agent-shell-* rules) and rejects configs where a custom forwarding
// rule sits ahead of security deny rules and would bypass egress accounting (R-01).
func validateConfigForEgressAccounting(cfg map[string]any, managedTags []string) error {
	route, ok := cfg["route"].(map[string]any)
	if !ok || route == nil {
		return nil
	}
	rawRules, _ := route["rules"].([]any)
	existingRules := make([]any, 0, len(rawRules))
	for _, item := range rawRules {
		if m, ok := item.(map[string]any); ok {
			if strings.HasPrefix(stringField(m, "outbound"), egressTagPrefix) {
				continue
			}
		}
		existingRules = append(existingRules, item)
	}
	insertIdx := findEgressRuleInsertIndex(existingRules)
	return validateRulesForEgressAccounting(existingRules, insertIdx, managedTags)
}

func validateRulesForEgressAccounting(existingRules []any, insertIdx int, managedTags []string) error {
	if insertIdx <= 0 {
		return nil
	}
	managedSet := make(map[string]struct{}, len(managedTags))
	for _, tag := range managedTags {
		if t := strings.TrimSpace(tag); t != "" {
			managedSet[t] = struct{}{}
		}
	}
	for i := 0; i < insertIdx && i < len(existingRules); i++ {
		m, ok := existingRules[i].(map[string]any)
		if !ok {
			continue
		}
		if isNonBypassingRule(m) {
			continue
		}
		if ruleMatchesManagedInbound(m, managedSet) {
			outDesc := firstNonEmpty(stringField(m, "outbound"), stringField(m, "action"), "route")
			return fmt.Errorf("sing-box route.rules[%d] forwards traffic (%q) for managed inbound(s) ahead of security reject rules (egress insert index=%d), which would bypass per-UUID egress traffic accounting (R-01); move reject/block security rules ahead of custom outbound rules or scope that rule strictly to unmanaged inbounds before attaching", i, outDesc, insertIdx)
		}
	}
	return nil
}

// isNonBypassingRule reports whether a route rule cannot forward managed-inbound
// user egress traffic around mini-agent-shell's SOCKS5 accounting hub.
func isNonBypassingRule(m map[string]any) bool {
	action := strings.ToLower(strings.TrimSpace(stringField(m, "action")))
	outbound := strings.ToLower(strings.TrimSpace(stringField(m, "outbound")))
	switch action {
	case "sniff", "resolve", "hijack-dns", "route-options", "reject":
		return true
	case "", "route":
		return outbound == "block"
	default:
		return false
	}
}

// ruleMatchesManagedInbound returns true unless the rule is explicitly and
// non-invertedly restricted to unmanaged inbound tag(s) disjoint from managedSet.
func ruleMatchesManagedInbound(m map[string]any, managedSet map[string]struct{}) bool {
	if inv, _ := m["invert"].(bool); inv {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(stringField(m, "type")), "logical") {
		return true
	}
	inbounds := extractRuleStringList(m["inbound"])
	if len(inbounds) == 0 {
		return true
	}
	for _, tag := range inbounds {
		if _, ok := managedSet[tag]; ok {
			return true
		}
	}
	return false
}

func extractRuleStringList(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []string:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	}
	return nil
}

// findEgressRuleInsertIndex returns the safe insertion position inside existing
// route.rules so that every security deny rule (action="reject" / outbound="block"
// with explicit matchers) and pre-routing rule (sniff / resolve / hijack-dns)
// retains higher priority than injected egress rules, while an unconditional
// catch-all final `{"action": "reject"}` rule stays AFTER our egress rules.
func findEgressRuleInsertIndex(existingRules []any) int {
	insertIdx := 0
	for i, item := range existingRules {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(stringField(m, "action")))
		outbound := strings.ToLower(strings.TrimSpace(stringField(m, "outbound")))
		// Pre-routing actions (sniff / resolve / hijack-dns / route-options) are
		// non-terminal or DNS-only and always precede egress routing rules.
		if action == "sniff" || action == "resolve" || action == "hijack-dns" || action == "route-options" {
			insertIdx = i + 1
			continue
		}
		// Stop before an unconditional terminal catch-all rule (e.g. `{"action": "reject"}`
		// or `{"outbound": "direct"}` with no matchers).
		if isCatchAllRule(m) {
			break
		}
		// Keep every conditional security deny rule (ip_is_private, ip_cidr, domain, etc.)
		// strictly ahead of injected egress rules.
		if action == "reject" || outbound == "block" {
			insertIdx = i + 1
		}
	}
	return insertIdx
}

// isCatchAllRule reports whether a route rule has no match conditions (only
// action/outbound/method/no_drop fields), e.g. a final `{"action": "reject"}` rule.
func isCatchAllRule(m map[string]any) bool {
	for k := range m {
		switch k {
		case "action", "outbound", "method", "no_drop", "type":
			continue
		default:
			return false
		}
	}
	return true
}

func buildSocksOutbound(tag, host string, port int, user, pass string) map[string]any {
	ob := map[string]any{
		"type":        "socks",
		"tag":         tag,
		"server":      host,
		"server_port": port,
		"version":     "5",
	}
	if user != "" && pass != "" {
		ob["username"] = user
		ob["password"] = pass
	}
	return ob
}

func egressUserOutboundTag(email string) string {
	sum := sha256.Sum256([]byte(email))
	return userEgressOutPrefix + hex.EncodeToString(sum[:8])
}

func resolveSingboxUserKey(u panelapi.User) string {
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

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
