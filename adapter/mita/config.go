package mita

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const (
	egressProxyName = "mini-agent-shell-egress"
	maxMieruNameLen = 64
	maxMieruPassLen = 64
)

// MarshalConfigIR renders a core-agnostic ConfigIR into an official `mita`
// server_config.json file accepted by `mita apply config` / `mita replace config`.
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	if len(ir.Inbounds) == 0 {
		return nil, fmt.Errorf("config IR has no inbounds")
	}
	var mieruIn *core.InboundIR
	for i := range ir.Inbounds {
		if strings.EqualFold(strings.TrimSpace(ir.Inbounds[i].Protocol), "mieru") {
			mieruIn = &ir.Inbounds[i]
			break
		}
	}
	if mieruIn == nil {
		return nil, fmt.Errorf("mita adapter requires a mieru inbound, got %q", ir.Inbounds[0].Protocol)
	}
	if mieruIn.Mieru == nil || len(mieruIn.Mieru.PortBindings) == 0 {
		return nil, fmt.Errorf("mieru inbound %q has no port bindings", mieruIn.Tag)
	}

	pbs := make([]map[string]any, 0, len(mieruIn.Mieru.PortBindings))
	for _, b := range mieruIn.Mieru.PortBindings {
		protoStr := strings.ToUpper(strings.TrimSpace(b.Protocol))
		if protoStr == "" {
			protoStr = "TCP"
		}
		item := map[string]any{"protocol": protoStr}
		if b.PortRange != "" {
			item["portRange"] = b.PortRange
		} else if b.Port > 0 {
			item["port"] = b.Port
		}
		pbs = append(pbs, item)
	}

	root := map[string]any{
		"portBindings": pbs,
		"users":        []any{},
		"loggingLevel": "WARN",
	}
	listen := strings.TrimSpace(mieruIn.Listen)
	if listen != "" && listen != "0.0.0.0" && listen != "::" {
		root["listenIPAddress"] = listen
	}
	if mieruIn.Mieru.MTU > 0 {
		root["mtu"] = mieruIn.Mieru.MTU
	}
	adv := map[string]any{}
	if mieruIn.Mieru.TCPIdleTimeout != "" {
		adv["tcpIdleTimeout"] = mieruIn.Mieru.TCPIdleTimeout
	} else {
		adv["tcpIdleTimeout"] = "5m"
	}
	if mieruIn.Mieru.UserHintIsMandatory {
		adv["userHintIsMandatory"] = true
	}
	if len(adv) > 0 {
		root["advancedSettings"] = adv
	}
	if tp := strings.TrimSpace(mieruIn.Mieru.TrafficPattern); tp != "" {
		tpObj, err := core.ParseMieruTrafficPattern(tp)
		if err != nil {
			return nil, fmt.Errorf("invalid mieru traffic_pattern: %w", err)
		}
		if len(tpObj) > 0 {
			root["trafficPattern"] = tpObj
		}
	}
	if len(mieruIn.CoreOverride) > 0 {
		clean, err := core.SanitizeCoreOverride(mieruIn.CoreOverride)
		if err != nil {
			return nil, err
		}
		root = core.DeepMergeMap(root, clean)
		root["portBindings"] = pbs
		root["users"] = []any{}
		delete(root, "egress")
		if listen != "" && listen != "0.0.0.0" && listen != "::" {
			root["listenIPAddress"] = listen
		} else {
			delete(root, "listenIPAddress")
		}
	}
	if rawTP, ok := root["trafficPattern"]; ok && rawTP != nil {
		tpMap, ok := rawTP.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid mieru trafficPattern: must be JSON object")
		}
		if err := core.ValidateMieruTrafficPatternObject(tpMap); err != nil {
			return nil, fmt.Errorf("invalid merged mieru trafficPattern: %w", err)
		}
	}

	return json.MarshalIndent(root, "", "  ")
}

// extractJSONObject locates the first balanced top-level JSON object in raw
// output, tolerating any leading/trailing CLI log text printed by `mita`.
func extractJSONObject(raw []byte) ([]byte, error) {
	start := bytes.IndexByte(raw, '{')
	if start < 0 {
		return nil, fmt.Errorf("no JSON object found in mita output")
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
	return nil, fmt.Errorf("unterminated JSON object in mita output")
}

func parseConfigObject(raw []byte) (map[string]any, error) {
	objBytes, err := extractJSONObject(raw)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(objBytes, &m); err != nil {
		return nil, fmt.Errorf("unmarshal mita config JSON: %w", err)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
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

// equalMitaNonUserConfig compares two mita server configs ignoring the mutable
// `users` slice so changes to non-hot-reloadable fields (e.g. trafficPattern,
// mtu, advancedSettings, dns, egress) trigger a stop+start instead of reload.
func equalMitaNonUserConfig(a, b map[string]any) bool {
	norm := func(src map[string]any) any {
		cp := make(map[string]any, len(src))
		for k, v := range src {
			if k == "users" {
				continue
			}
			cp[k] = v
		}
		raw, err := json.Marshal(cp)
		if err != nil {
			return nil
		}
		var out any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil
		}
		return out
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// injectEgressProxy configures official `mita` to route all outbound traffic
// through the shell's local SOCKS5 rate-limiting proxy. Returns true if the
// resulting egress block differs from the previous one.
func injectEgressProxy(cfg map[string]any, ep *core.EgressEndpoint) bool {
	if ep == nil || ep.Host == "" || ep.Port <= 0 {
		return false
	}
	proxyEntry := map[string]any{
		"name":     egressProxyName,
		"protocol": "SOCKS5_PROXY_PROTOCOL",
		"host":     ep.Host,
		"port":     ep.Port,
	}
	authUser := ep.Username
	if ep.UserPassthrough {
		authUser = "$USER"
	}
	if authUser != "" && ep.Password != "" {
		proxyEntry["socks5Authentication"] = map[string]any{
			"user":     authUser,
			"password": ep.Password,
		}
	}
	desired := map[string]any{
		"proxies": []any{proxyEntry},
		"rules": []any{
			map[string]any{
				"ipRanges":    []any{"*"},
				"domainNames": []any{"*"},
				"action":      "PROXY",
				"proxyNames":  []any{egressProxyName},
			},
		},
	}

	// Compare normalized JSON shapes so int vs float64 differences don't trigger false restarts.
	prevBytes, _ := json.Marshal(cfg["egress"])
	nextBytes, _ := json.Marshal(desired)
	var prevNorm, nextNorm any
	_ = json.Unmarshal(prevBytes, &prevNorm)
	_ = json.Unmarshal(nextBytes, &nextNorm)

	cfg["egress"] = desired
	return !reflect.DeepEqual(prevNorm, nextNorm)
}

// buildMitaUsers maps panel users into official mita `users[]` JSON entries.
// Official mita rejects an empty users list, so when zero panel users exist
// a cryptographically random 256-bit unguessable placeholder user is emitted
// to cleanly revoke all real users.
func buildMitaUsers(users []panelapi.User) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(users))
	seen := make(map[string]struct{}, len(users))
	for _, u := range users {
		name := resolveMieruUsername(u)
		pass := firstNonEmpty(u.Password, u.UUID)
		if name == "" || pass == "" {
			continue
		}
		if len(name) > maxMieruNameLen || len(pass) > maxMieruPassLen {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, map[string]any{
			"name":     name,
			"password": pass,
		})
	}
	if len(out) == 0 {
		var b [40]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("generate placeholder mita user: %w", err)
		}
		out = append(out, map[string]any{
			"name":     "__empty_" + hex.EncodeToString(b[:8]),
			"password": hex.EncodeToString(b[8:40]),
		})
	}
	return out, nil
}

// resolveMieruUsername matches Xboard ClashMeta.php buildMieru (username == UUID)
// while respecting explicit non-numeric custom names in local users.json.
func resolveMieruUsername(u panelapi.User) string {
	idStr := ""
	if u.ID > 0 {
		idStr = strconv.Itoa(u.ID)
	}
	if u.ID >= 0 && u.Name != "" && u.Name != idStr {
		return u.Name
	}
	if u.UUID != "" {
		return u.UUID
	}
	return idStr
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
