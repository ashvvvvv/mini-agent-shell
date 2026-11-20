package hysteria

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"mini-agent-shell/core"
)

const (
	defaultInboundTag  = "hy2-in"
	defaultAuthListen  = "127.0.0.1:18080"
	defaultAuthPath    = "/auth"
	defaultStatsListen = "127.0.0.1:9999"
	egressOutboundName = "mini-agent-shell-egress"
)

type hysteriaConfigMeta struct {
	AuthType        string
	AuthURL         string
	AuthListen      string
	AuthPath        string
	StatsListen     string
	StatsSecret     string
	Socks5Outbounds []string
	IsJSON          bool
}

func (m hysteriaConfigMeta) HasSocks5Addr(host string, port int) bool {
	want := normalizeDialAddr(net.JoinHostPort(host, strconv.Itoa(port)))
	for _, addr := range m.Socks5Outbounds {
		if normalizeDialAddr(addr) == want {
			return true
		}
	}
	return false
}

// MarshalConfigIR renders a core-agnostic ConfigIR into an official Hysteria 2
// server JSON configuration (accepted natively by `hysteria server -c <file>`).
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	if len(ir.Inbounds) == 0 {
		return nil, fmt.Errorf("config IR has no inbounds")
	}
	var hy2In *core.InboundIR
	for i := range ir.Inbounds {
		p := strings.ToLower(strings.TrimSpace(ir.Inbounds[i].Protocol))
		if p == "hysteria2" || p == "hysteria" || p == "hy2" {
			hy2In = &ir.Inbounds[i]
			break
		}
	}
	if hy2In == nil {
		return nil, fmt.Errorf("hysteria adapter requires a hysteria2 inbound, got %q", ir.Inbounds[0].Protocol)
	}
	if hy2In.Port <= 0 || hy2In.Port > 65535 {
		return nil, fmt.Errorf("hysteria2 inbound %q has invalid port %d", hy2In.Tag, hy2In.Port)
	}
	if hy2In.TLS == nil || hy2In.TLS.CertPath == "" || hy2In.TLS.KeyPath == "" {
		return nil, fmt.Errorf("hysteria2 inbound %q requires TLS cert and key paths", hy2In.Tag)
	}

	var secretBytes [16]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return nil, fmt.Errorf("generate hysteria trafficStats secret: %w", err)
	}
	secret := hex.EncodeToString(secretBytes[:])

	listen := fmt.Sprintf(":%d", hy2In.Port)
	if ip := strings.TrimSpace(hy2In.Listen); ip != "" && ip != "0.0.0.0" && ip != "::" {
		listen = net.JoinHostPort(ip, strconv.Itoa(hy2In.Port))
	}

	root := map[string]any{
		"listen": listen,
		"tls": map[string]any{
			"cert": hy2In.TLS.CertPath,
			"key":  hy2In.TLS.KeyPath,
		},
		"auth": map[string]any{
			"type": "http",
			"http": map[string]any{
				"url": "http://" + defaultAuthListen + defaultAuthPath,
			},
		},
		"trafficStats": map[string]any{
			"listen": defaultStatsListen,
			"secret": secret,
		},
	}

	if hy2In.UpMbps > 0 || hy2In.DownMbps > 0 {
		bw := map[string]any{}
		if hy2In.UpMbps > 0 {
			bw["up"] = fmt.Sprintf("%d mbps", hy2In.UpMbps)
		}
		if hy2In.DownMbps > 0 {
			bw["down"] = fmt.Sprintf("%d mbps", hy2In.DownMbps)
		}
		root["bandwidth"] = bw
	}
	if hy2In.IgnoreClientBandwidth {
		root["ignoreClientBandwidth"] = true
	}
	if hy2In.ObfsType != "" && hy2In.ObfsPassword != "" {
		obfsType := strings.ToLower(strings.TrimSpace(hy2In.ObfsType))
		root["obfs"] = map[string]any{
			"type": obfsType,
			obfsType: map[string]any{
				"password": hy2In.ObfsPassword,
			},
		}
	}

	return json.MarshalIndent(root, "", "  ")
}

// parseHysteriaConfig extracts auth.http.url and trafficStats.{listen,secret}
// from either a JSON or YAML Hysteria 2 server config using pure Go stdlib.
func parseHysteriaConfig(raw []byte) (hysteriaConfigMeta, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return hysteriaConfigMeta{}, fmt.Errorf("empty hysteria config")
	}

	var meta hysteriaConfigMeta
	if strings.HasPrefix(trimmed, "{") {
		meta.IsJSON = true
		var root struct {
			Auth struct {
				Type string `json:"type"`
				HTTP struct {
					URL string `json:"url"`
				} `json:"http"`
			} `json:"auth"`
			TrafficStats struct {
				Listen string `json:"listen"`
				Secret string `json:"secret"`
			} `json:"trafficStats"`
			Outbounds []struct {
				Type   string `json:"type"`
				Socks5 struct {
					Addr string `json:"addr"`
				} `json:"socks5"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
			return hysteriaConfigMeta{}, fmt.Errorf("parse hysteria json config: %w", err)
		}
		meta.AuthType = strings.ToLower(strings.TrimSpace(root.Auth.Type))
		meta.AuthURL = strings.TrimSpace(root.Auth.HTTP.URL)
		meta.StatsListen = normalizeDialAddr(root.TrafficStats.Listen)
		meta.StatsSecret = strings.TrimSpace(root.TrafficStats.Secret)
		for _, ob := range root.Outbounds {
			if strings.EqualFold(strings.TrimSpace(ob.Type), "socks5") && strings.TrimSpace(ob.Socks5.Addr) != "" {
				meta.Socks5Outbounds = append(meta.Socks5Outbounds, normalizeDialAddr(ob.Socks5.Addr))
			}
		}
	} else {
		meta = parseHysteriaYAMLSubset(trimmed)
	}

	if meta.AuthURL != "" {
		if u, err := url.Parse(meta.AuthURL); err == nil && u.Host != "" {
			meta.AuthListen = u.Host
			if u.Path != "" {
				meta.AuthPath = u.Path
			} else {
				meta.AuthPath = defaultAuthPath
			}
		}
	}
	return meta, nil
}

// parseHysteriaYAMLSubset extracts the top-level `auth` and `trafficStats`
// blocks from a standard Hysteria 2 YAML file with zero external dependencies.
func parseHysteriaYAMLSubset(src string) hysteriaConfigMeta {
	var meta hysteriaConfigMeta
	type section struct {
		indent int
		key    string
	}
	var stack []section

	for _, rawLine := range strings.Split(src, "\n") {
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := countLeadingSpaces(line)
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "-") {
			// Handle YAML list item entries such as "- name: foo" under outbounds.
			afterDash := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if afterDash == "" {
				continue
			}
			trimmed = afterDash
			indent += 2
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := unquoteYAMLValue(strings.TrimSpace(v))

		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		pathParts := make([]string, 0, len(stack)+1)
		for _, s := range stack {
			pathParts = append(pathParts, s.key)
		}
		pathParts = append(pathParts, key)
		fullPath := strings.ToLower(strings.Join(pathParts, "."))

		if val == "" {
			stack = append(stack, section{indent: indent, key: key})
			continue
		}

		switch fullPath {
		case "auth.type":
			meta.AuthType = strings.ToLower(val)
		case "auth.http.url":
			meta.AuthURL = val
		case "trafficstats.listen":
			meta.StatsListen = normalizeDialAddr(val)
		case "trafficstats.secret":
			meta.StatsSecret = val
		case "outbounds.socks5.addr":
			meta.Socks5Outbounds = append(meta.Socks5Outbounds, normalizeDialAddr(val))
		}
	}
	return meta
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func countLeadingSpaces(line string) int {
	n := 0
	for _, r := range line {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func unquoteYAMLValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func normalizeDialAddr(listen string) string {
	v := strings.TrimSpace(listen)
	if v == "" {
		return ""
	}
	v = strings.TrimPrefix(v, "http://")
	v = strings.TrimSuffix(v, "/")
	if strings.HasPrefix(v, ":") {
		return "127.0.0.1" + v
	}
	host, port, err := net.SplitHostPort(v)
	if err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return v
}

// injectEgressAndMetaIntoJSONConfig updates a JSON Hysteria 2 config with live
// egress SOCKS5 outbound + ACL, optional HY2Tuning overrides, and auth URL.
func injectEgressAndMetaIntoJSONConfig(raw []byte, authURL string, ep *core.EgressEndpoint, tuning core.HY2Tuning) ([]byte, error) {
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("unmarshal hysteria json config: %w", err)
	}
	if authURL != "" {
		cfg["auth"] = map[string]any{
			"type": "http",
			"http": map[string]any{
				"url": authURL,
			},
		}
	}
	if tuning.Enabled {
		if tuning.UpMbps > 0 || tuning.DownMbps > 0 {
			bw, _ := cfg["bandwidth"].(map[string]any)
			if bw == nil {
				bw = map[string]any{}
			}
			if tuning.UpMbps > 0 {
				bw["up"] = fmt.Sprintf("%d mbps", tuning.UpMbps)
			}
			if tuning.DownMbps > 0 {
				bw["down"] = fmt.Sprintf("%d mbps", tuning.DownMbps)
			}
			cfg["bandwidth"] = bw
		}
		if tuning.IgnoreClientBandwidth {
			cfg["ignoreClientBandwidth"] = true
		}
	}
	if ep != nil && ep.Host != "" && ep.Port > 0 {
		socksCfg := map[string]any{
			"addr": net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)),
		}
		if ep.Username != "" && ep.Password != "" {
			socksCfg["username"] = ep.Username
			socksCfg["password"] = ep.Password
		}
		egressOutbound := map[string]any{
			"name":   egressOutboundName,
			"type":   "socks5",
			"socks5": socksCfg,
		}

		// Merge outbounds: preserve all existing user outbounds, strip only any
		// previous mini-agent-shell-egress entry, and ensure direct fallback exists.
		existingOuts, _ := cfg["outbounds"].([]any)
		mergedOuts := make([]any, 0, len(existingOuts)+2)
		hasDirect := false
		for _, item := range existingOuts {
			if m, ok := item.(map[string]any); ok {
				name, _ := m["name"].(string)
				if name == egressOutboundName {
					continue
				}
				if name == "direct" {
					hasDirect = true
				}
			}
			mergedOuts = append(mergedOuts, item)
		}
		mergedOuts = append(mergedOuts, egressOutbound)
		if !hasDirect {
			mergedOuts = append(mergedOuts, map[string]any{"name": "direct", "type": "direct"})
		}
		cfg["outbounds"] = mergedOuts

		// Merge ACL semantically: NEVER clobber external acl.file or existing
		// reject(...) security rules. Keep all existing reject / custom rules
		// BEFORE our catch-all egress rule, replacing only trailing direct(all)/default(all).
		aclObj, _ := cfg["acl"].(map[string]any)
		if aclObj != nil {
			if filePath, _ := aclObj["file"].(string); strings.TrimSpace(filePath) != "" {
				return nil, fmt.Errorf("hysteria config uses external acl.file %q; refusing to overwrite existing ACL automatically — configure %s(%s) manually", filePath, egressOutboundName, "all")
			}
		} else {
			aclObj = map[string]any{}
		}
		rawInline, _ := aclObj["inline"].([]any)
		mergedInline := make([]string, 0, len(rawInline)+1)
		for _, item := range rawInline {
			rule, ok := item.(string)
			if !ok {
				continue
			}
			trimmedRule := strings.TrimSpace(rule)
			if trimmedRule == "" {
				continue
			}
			if strings.HasPrefix(trimmedRule, egressOutboundName+"(") {
				continue
			}
			// Replace unconditional catch-all direct(all) / default(all) with our egress hub.
			lowerRule := strings.ToLower(strings.ReplaceAll(trimmedRule, " ", ""))
			if lowerRule == "direct(all)" || lowerRule == "default(all)" {
				continue
			}
			mergedInline = append(mergedInline, trimmedRule)
		}
		mergedInline = append(mergedInline, egressOutboundName+"(all)")
		aclObj["inline"] = mergedInline
		cfg["acl"] = aclObj
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
