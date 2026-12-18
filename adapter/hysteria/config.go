package hysteria

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"mini-agent-shell/core"
)

const (
	defaultInboundTag  = "hy2-in"
	defaultAuthListen  = "127.0.0.1:18080"
	defaultAuthPath    = "/auth"
	defaultStatsListen        = "127.0.0.1:9999"
	egressOutboundName        = "mini-agent-shell-egress"
	egressRouteOutboundPrefix = "mini-agent-shell-egress-ob-"
)

// ErrUnsupportedChainVersion indicates the host hysteria binary is older than
// v2.14.0 (which introduced expr-based acl.rules matching auth.id).
var ErrUnsupportedChainVersion = errors.New("hysteria per-user chain routing requires Hysteria v2.14.0+")

var checkHysteriaVersionFn = requireMinVersion

func requireMinVersion(ctx context.Context, bin string, wantMajor, wantMinor int) error {
	out, err := exec.CommandContext(ctx, bin, "version").CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: failed to run %q version: %v", ErrUnsupportedChainVersion, bin, err)
	}
	major, minor, patch, raw, isPre, ok := parseHysteriaVersion(string(out))
	if !ok {
		return fmt.Errorf("%w: unable to parse version from %q output", ErrUnsupportedChainVersion, bin)
	}
	if major < wantMajor || (major == wantMajor && minor < wantMinor) {
		return fmt.Errorf("%w (got %s)", ErrUnsupportedChainVersion, raw)
	}
	if major == wantMajor && minor == wantMinor && patch == 0 && isPre {
		return fmt.Errorf("%w (got prerelease %s)", ErrUnsupportedChainVersion, raw)
	}
	return nil
}

func parseHysteriaVersion(output string) (major, minor, patch int, raw string, isPrerelease, ok bool) {
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		val, found := strings.CutPrefix(trimmed, "Version:")
		if !found {
			continue
		}
		raw = strings.TrimSpace(val)
		v := raw
		if i := strings.LastIndex(v, "/"); i >= 0 {
			v = v[i+1:]
		}
		v = strings.TrimPrefix(v, "v")
		if i := strings.IndexByte(v, '+'); i >= 0 {
			v = v[:i]
		}
		corePart := v
		if i := strings.IndexByte(corePart, '-'); i >= 0 {
			isPrerelease = true
			corePart = corePart[:i]
		}
		parts := strings.Split(corePart, ".")
		if len(parts) < 2 {
			return 0, 0, 0, raw, false, false
		}
		maj, err1 := strconv.Atoi(parts[0])
		min, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || maj < 0 || min < 0 {
			return 0, 0, 0, raw, false, false
		}
		var pat int
		if len(parts) >= 3 {
			p, err3 := strconv.Atoi(parts[2])
			if err3 != nil || p < 0 {
				return 0, 0, 0, raw, false, false
			}
			pat = p
		}
		return maj, min, pat, raw, isPrerelease, true
	}
	return 0, 0, 0, "", false, false
}

type parsedOutbound struct {
	Name           string
	Type           string
	Socks5Addr     string
	Socks5Username string
	Socks5Password string
}

type hysteriaConfigMeta struct {
	AuthType    string
	AuthURL     string
	AuthListen  string
	AuthPath    string
	StatsListen string
	StatsSecret string
	Outbounds   []parsedOutbound
	ACLFile     string
	ACLInline   []string
	HasExprACL  bool // Hysteria v2.14+ acl.rules / acl.rulesFile
	IsJSON      bool
}

// AttachedEgress reads the fixed credentials of an already-running daemon.
// Engine.Start still verifies its auth callback and ACL against the bound proxy.
func AttachedEgress(path, listen string) (string, string, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", err
	}
	meta, err := parseHysteriaConfig(raw)
	if err != nil {
		return "", "", "", err
	}
	for _, ob := range meta.Outbounds {
		host, port, err := net.SplitHostPort(ob.Socks5Addr)
		if err != nil || !(net.ParseIP(host).IsLoopback() || host == "localhost") || listen != "" && normalizeDialAddr(listen) != ob.Socks5Addr {
			continue
		}
		n, _ := strconv.Atoi(port)
		if ok, _ := meta.HasVerifiedSocks5Egress(path, host, n, ob.Socks5Username, ob.Socks5Password); ok && ob.Socks5Username != "" && ob.Socks5Password != "" {
			return ob.Socks5Addr, ob.Socks5Username, ob.Socks5Password, nil
		}
	}
	return "", "", "", fmt.Errorf("attached hysteria requires an authenticated default loopback SOCKS5 outbound")
}

// HasVerifiedSocks5Egress verifies that the Hysteria 2 config both defines a
// socks5 outbound matching (host, port, user, pass) AND routes traffic to it
// either as the default first outbound or via an active `<name>(all)` rule in
// `acl.inline` or `acl.file` (M-03).
func (m hysteriaConfigMeta) HasVerifiedSocks5Egress(cfgPath, host string, port int, user, pass string) (bool, string) {
	wantAddr := normalizeDialAddr(net.JoinHostPort(host, strconv.Itoa(port)))
	matchedIdx := -1
	matchedName := ""
	addrMatched := false

	for i, ob := range m.Outbounds {
		if !strings.EqualFold(strings.TrimSpace(ob.Type), "socks5") {
			continue
		}
		if normalizeDialAddr(ob.Socks5Addr) != wantAddr {
			continue
		}
		addrMatched = true
		if (user != "" || pass != "") && (ob.Socks5Username != user || ob.Socks5Password != pass) {
			continue
		}
		matchedIdx = i
		matchedName = strings.TrimSpace(ob.Name)
		break
	}
	if matchedIdx < 0 {
		if addrMatched {
			return false, fmt.Sprintf("socks5 outbound for %s has mismatched username/password credentials", wantAddr)
		}
		return false, fmt.Sprintf("no matching socks5 outbound found for %s", wantAddr)
	}

	if m.HasExprACL {
		return false, fmt.Sprintf("config uses Hysteria v2.14+ acl.rules/acl.rulesFile which cannot be statically verified for socks5 outbound %q", matchedName)
	}

	if strings.TrimSpace(m.ACLFile) != "" {
		aclPath := strings.TrimSpace(m.ACLFile)
		if !filepath.IsAbs(aclPath) && cfgPath != "" {
			aclPath = filepath.Join(filepath.Dir(cfgPath), aclPath)
		}
		rawACL, err := os.ReadFile(aclPath)
		if err != nil {
			return false, fmt.Sprintf("cannot read acl.file %q to verify routing to socks5 outbound %q: %v", aclPath, matchedName, err)
		}
		var fileRules []string
		for _, line := range strings.Split(string(rawACL), "\n") {
			r := strings.TrimSpace(stripYAMLComment(line))
			if r != "" {
				fileRules = append(fileRules, r)
			}
		}
		return evaluateHysteriaACLRules("acl.file", fileRules, matchedName, matchedIdx)
	}

	if len(m.ACLInline) > 0 {
		return evaluateHysteriaACLRules("acl.inline", m.ACLInline, matchedName, matchedIdx)
	}

	// Without ACL, Hysteria 2 routes all traffic to outbounds[0].
	if matchedIdx == 0 {
		return true, ""
	}
	defaultName := ""
	if len(m.Outbounds) > 0 {
		defaultName = m.Outbounds[0].Name
	}
	return false, fmt.Sprintf("socks5 outbound %q is at outbounds[%d] (default outbound is %q) without an acl.inline %s(all) rule", matchedName, matchedIdx, defaultName, matchedName)
}

func evaluateHysteriaACLRules(source string, rules []string, matchedName string, matchedIdx int) (bool, string) {
	wantRule := strings.ToLower(matchedName) + "(all)"
	foundAll := false
	for _, rule := range rules {
		compact := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(rule), " ", ""))
		if compact == "" {
			continue
		}
		if matchedName != "" && compact == wantRule {
			foundAll = true
			break
		}
		// Any preceding catch-all `<outbound>(all)` rule (direct, default, warp,
		// reject, etc.) terminates ACL evaluation before traffic can reach our
		// socks5 outbound (M-01).
		if strings.HasSuffix(compact, "(all)") {
			return false, fmt.Sprintf("%s rule %q precedes or overrides socks5 outbound %q", source, strings.TrimSpace(rule), matchedName)
		}
	}
	if foundAll || matchedIdx == 0 {
		return true, ""
	}
	return false, fmt.Sprintf("socks5 outbound %q is not outbounds[0] and %s has no %s(all) rule", matchedName, source, matchedName)
}

// isConcreteListenAddr checks that addr has an explicit non-zero TCP port.
func isConcreteListenAddr(addr string) bool {
	v := strings.TrimSpace(addr)
	if v == "" {
		return false
	}
	_, portStr, err := net.SplitHostPort(v)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port > 0 && port <= 65535
}

// sameBindAddress reports whether two host:port addresses refer to the same
// port and equivalent bind host (treating loopback aliases localhost/127.0.0.1/::1
// as equivalent).
func sameBindAddress(a, b string) bool {
	aNorm := normalizeDialAddr(a)
	bNorm := normalizeDialAddr(b)
	if aNorm == bNorm && aNorm != "" {
		return true
	}
	aHost, aPort, err1 := net.SplitHostPort(aNorm)
	bHost, bPort, err2 := net.SplitHostPort(bNorm)
	if err1 != nil || err2 != nil || aPort != bPort || aPort == "" || aPort == "0" {
		return false
	}
	isLoopback := func(h string) bool {
		h = strings.ToLower(strings.Trim(h, "[]"))
		if h == "localhost" {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	return isLoopback(aHost) && isLoopback(bHost)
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

	statsListen := ir.APIAddr
	if statsListen == "" {
		statsListen = defaultStatsListen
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
			"listen": statsListen,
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
	if len(hy2In.CoreOverride) > 0 {
		clean, err := core.SanitizeCoreOverride(hy2In.CoreOverride)
		if err != nil {
			return nil, err
		}
		root = core.DeepMergeMap(root, clean)
		delete(root, "outbounds")
		delete(root, "acl")
		root["listen"] = listen
		root["auth"] = map[string]any{
			"type": "http",
			"http": map[string]any{
				"url": "http://" + defaultAuthListen + defaultAuthPath,
			},
		}
		root["trafficStats"] = map[string]any{
			"listen": statsListen,
			"secret": secret,
		}
		tlsMap, _ := root["tls"].(map[string]any)
		if tlsMap == nil {
			tlsMap = map[string]any{}
		}
		tlsMap["cert"] = hy2In.TLS.CertPath
		tlsMap["key"] = hy2In.TLS.KeyPath
		root["tls"] = tlsMap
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
				Name   string `json:"name"`
				Type   string `json:"type"`
				Socks5 struct {
					Addr     string `json:"addr"`
					Username string `json:"username"`
					Password string `json:"password"`
				} `json:"socks5"`
			} `json:"outbounds"`
			ACL struct {
				File      string   `json:"file"`
				Inline    []string `json:"inline"`
				Rules     []any    `json:"rules"`
				RulesFile string   `json:"rulesFile"`
			} `json:"acl"`
		}
		if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
			return hysteriaConfigMeta{}, fmt.Errorf("parse hysteria json config: %w", err)
		}
		meta.AuthType = strings.ToLower(strings.TrimSpace(root.Auth.Type))
		meta.AuthURL = strings.TrimSpace(root.Auth.HTTP.URL)
		meta.StatsListen = normalizeDialAddr(root.TrafficStats.Listen)
		meta.StatsSecret = strings.TrimSpace(root.TrafficStats.Secret)
		meta.ACLFile = strings.TrimSpace(root.ACL.File)
		if len(root.ACL.Rules) > 0 || strings.TrimSpace(root.ACL.RulesFile) != "" {
			meta.HasExprACL = true
		}
		for _, rule := range root.ACL.Inline {
			if r := strings.TrimSpace(rule); r != "" {
				meta.ACLInline = append(meta.ACLInline, r)
			}
		}
		for _, ob := range root.Outbounds {
			meta.Outbounds = append(meta.Outbounds, parsedOutbound{
				Name:           strings.TrimSpace(ob.Name),
				Type:           strings.ToLower(strings.TrimSpace(ob.Type)),
				Socks5Addr:     normalizeDialAddr(ob.Socks5.Addr),
				Socks5Username: strings.TrimSpace(ob.Socks5.Username),
				Socks5Password: strings.TrimSpace(ob.Socks5.Password),
			})
		}
	} else {
		meta = parseHysteriaYAMLSubset(trimmed)
	}

	if meta.AuthURL != "" {
		if u, err := url.Parse(meta.AuthURL); err == nil && u.Host != "" {
			authHost := u.Host
			if _, _, splitErr := net.SplitHostPort(authHost); splitErr != nil {
				// Standard HTTP URL without explicit port defaults to :80 (or :443 for https).
				if strings.EqualFold(u.Scheme, "https") {
					authHost = net.JoinHostPort(authHost, "443")
				} else {
					authHost = net.JoinHostPort(authHost, "80")
				}
			}
			meta.AuthListen = authHost
			if u.Path != "" {
				meta.AuthPath = u.Path
			} else {
				meta.AuthPath = defaultAuthPath
			}
		}
	}
	return meta, nil
}

// parseHysteriaYAMLSubset extracts `auth`, `trafficStats`, `outbounds`, and
// `acl` blocks from a standard Hysteria 2 YAML file with zero external deps.
func parseHysteriaYAMLSubset(src string) hysteriaConfigMeta {
	var meta hysteriaConfigMeta
	type section struct {
		indent int
		key    string
	}
	var stack []section
	stackPath := func() string {
		parts := make([]string, 0, len(stack))
		for _, s := range stack {
			parts = append(parts, s.key)
		}
		return strings.ToLower(strings.Join(parts, "."))
	}

	for _, rawLine := range strings.Split(src, "\n") {
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		rawIndent := countLeadingSpaces(line)
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "-") && (len(trimmed) == 1 || trimmed[1] == ' ' || trimmed[1] == '\t') {
			// Sequence item belongs to the nearest parent section at indent <= rawIndent.
			for len(stack) > 0 && stack[len(stack)-1].indent > rawIndent {
				stack = stack[:len(stack)-1]
			}
			afterDash := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			parentPath := stackPath()
			if parentPath == "acl.inline" {
				if val := unquoteYAMLValue(afterDash); val != "" {
					meta.ACLInline = append(meta.ACLInline, val)
				}
				continue
			}
			if parentPath == "acl.rules" {
				meta.HasExprACL = true
				continue
			}
			if parentPath == "outbounds" {
				meta.Outbounds = append(meta.Outbounds, parsedOutbound{})
			}
			if afterDash == "" {
				continue
			}
			trimmed = afterDash
			rawIndent += 2
		}

		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := unquoteYAMLValue(strings.TrimSpace(v))

		for len(stack) > 0 && stack[len(stack)-1].indent >= rawIndent {
			stack = stack[:len(stack)-1]
		}
		pathParts := make([]string, 0, len(stack)+1)
		for _, s := range stack {
			pathParts = append(pathParts, s.key)
		}
		pathParts = append(pathParts, key)
		fullPath := strings.ToLower(strings.Join(pathParts, "."))

		if val == "" {
			stack = append(stack, section{indent: rawIndent, key: key})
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
		case "acl.file":
			meta.ACLFile = val
		case "acl.inline":
			meta.ACLInline = append(meta.ACLInline, parseYAMLFlowList(val)...)
		case "acl.rulesfile":
			meta.HasExprACL = true
		case "acl.rules":
			if len(parseYAMLFlowList(val)) > 0 {
				meta.HasExprACL = true
			}
		case "outbounds.name":
			if len(meta.Outbounds) > 0 {
				meta.Outbounds[len(meta.Outbounds)-1].Name = val
			}
		case "outbounds.type":
			if len(meta.Outbounds) > 0 {
				meta.Outbounds[len(meta.Outbounds)-1].Type = strings.ToLower(val)
			}
		case "outbounds.socks5.addr":
			if len(meta.Outbounds) > 0 {
				meta.Outbounds[len(meta.Outbounds)-1].Socks5Addr = normalizeDialAddr(val)
			}
		case "outbounds.socks5.username":
			if len(meta.Outbounds) > 0 {
				meta.Outbounds[len(meta.Outbounds)-1].Socks5Username = val
			}
		case "outbounds.socks5.password":
			if len(meta.Outbounds) > 0 {
				meta.Outbounds[len(meta.Outbounds)-1].Socks5Password = val
			}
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

// parseYAMLFlowList parses a single-line YAML flow sequence such as
// `["reject(10.0.0.0/8)", "shell-egress(all)"]` or `[direct(all)]`.
func parseYAMLFlowList(v string) []string {
	s := strings.TrimSpace(v)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		if s != "" {
			return []string{unquoteYAMLValue(s)}
		}
		return nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			cur.WriteByte(c)
		case c == '"' && !inSingle:
			inDouble = !inDouble
			cur.WriteByte(c)
		case c == ',' && !inSingle && !inDouble:
			if item := unquoteYAMLValue(strings.TrimSpace(cur.String())); item != "" {
				out = append(out, item)
			}
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if item := unquoteYAMLValue(strings.TrimSpace(cur.String())); item != "" {
		out = append(out, item)
	}
	return out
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
		var directEntry any
		for _, item := range existingOuts {
			if m, ok := item.(map[string]any); ok {
				name, _ := m["name"].(string)
				if name == egressOutboundName || strings.HasPrefix(name, egressRouteOutboundPrefix) {
					continue
				}
				if name == "direct" {
					directEntry = item
					continue
				}
			}
			mergedOuts = append(mergedOuts, item)
		}
		mergedOuts = append(mergedOuts, egressOutbound)
		routes := slices.Clone(ep.Routes)
		slices.SortFunc(routes, func(a, b core.EgressRoute) int { return cmp.Compare(a.OutboundID, b.OutboundID) })
		for _, r := range routes {
			rSocks := map[string]any{
				"addr": net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)),
			}
			if r.Username != "" && ep.Password != "" {
				rSocks["username"] = r.Username
				rSocks["password"] = ep.Password
			}
			mergedOuts = append(mergedOuts, map[string]any{
				"name":   egressRouteOutboundPrefix + strconv.FormatInt(r.OutboundID, 10),
				"type":   "socks5",
				"socks5": rSocks,
			})
		}
		if directEntry != nil {
			mergedOuts = append(mergedOuts, directEntry)
		} else {
			mergedOuts = append(mergedOuts, map[string]any{"name": "direct", "type": "direct"})
		}
		cfg["outbounds"] = mergedOuts

		// Merge ACL semantically: NEVER clobber external acl.file or existing
		// reject(...) security rules. Keep all existing reject / custom rules
		// BEFORE our catch-all egress rule, replacing only trailing direct(all)/default(all).
		var recoveredLegacy []string
		aclObj, _ := cfg["acl"].(map[string]any)
		if aclObj != nil {
			if filePath, _ := aclObj["file"].(string); strings.TrimSpace(filePath) != "" {
				return nil, fmt.Errorf("hysteria config uses external acl.file %q; refusing to overwrite existing ACL automatically — configure %s(%s) manually", filePath, egressOutboundName, "all")
			}
			if rulesFile, _ := aclObj["rulesFile"].(string); strings.TrimSpace(rulesFile) != "" {
				return nil, fmt.Errorf("hysteria config uses Hysteria v2.14+ acl.rulesFile %q; refusing to overwrite existing ACL automatically — configure outbound %s manually", rulesFile, egressOutboundName)
			}
			if rawRules, ok := aclObj["rules"].([]any); ok && len(rawRules) > 0 {
				var managed bool
				recoveredLegacy, managed = extractShellManagedACLRules(rawRules)
				if !managed {
					return nil, fmt.Errorf("hysteria config uses Hysteria v2.14+ acl.rules; refusing to overwrite existing ACL automatically — configure outbound %s manually", egressOutboundName)
				}
			}
		} else {
			aclObj = map[string]any{}
		}
		rawInline, _ := aclObj["inline"].([]any)
		mergedInline := make([]string, 0, len(recoveredLegacy)+len(rawInline)+1)
		mergedInline = append(mergedInline, recoveredLegacy...)
		for _, item := range rawInline {
			rule, ok := item.(string)
			if !ok {
				continue
			}
			trimmedRule := strings.TrimSpace(rule)
			if trimmedRule == "" {
				continue
			}
			if strings.HasPrefix(trimmedRule, egressOutboundName+"(") || strings.HasPrefix(trimmedRule, egressRouteOutboundPrefix) {
				continue
			}
			// Replace unconditional catch-all direct(all) / default(all) with our egress hub.
			lowerRule := strings.ToLower(strings.ReplaceAll(trimmedRule, " ", ""))
			if lowerRule == "direct(all)" || lowerRule == "default(all)" {
				continue
			}
			mergedInline = append(mergedInline, trimmedRule)
		}
		if len(routes) > 0 {
			rules := make([]any, 0, len(mergedInline)+len(routes)+1)
			for _, rule := range mergedInline {
				rules = append(rules, map[string]any{"legacy": rule})
			}
			for _, r := range routes {
				idStr := strconv.FormatInt(r.OutboundID, 10)
				rules = append(rules, map[string]any{
					"outbound": egressRouteOutboundPrefix + idStr,
					"match":    fmt.Sprintf(`auth.id endsWith "@%s"`, idStr),
				})
			}
			rules = append(rules, map[string]any{"outbound": egressOutboundName})
			delete(aclObj, "inline")
			aclObj["rules"] = rules
		} else {
			mergedInline = append(mergedInline, egressOutboundName+"(all)")
			delete(aclObj, "rules")
			aclObj["inline"] = mergedInline
		}
		cfg["acl"] = aclObj
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// extractShellManagedACLRules reports whether every entry in rawRules was
// emitted by mini-agent-shell (shell-managed egress outbound or wrapped legacy
// inline rule) and returns any recovered legacy rules in order.
func extractShellManagedACLRules(rawRules []any) ([]string, bool) {
	var legacy []string
	for _, item := range rawRules {
		m, ok := item.(map[string]any)
		if !ok || len(m) == 0 {
			return nil, false
		}
		if leg, hasLeg := m["legacy"].(string); hasLeg {
			if len(m) != 1 || strings.TrimSpace(leg) == "" {
				return nil, false
			}
			legacy = append(legacy, strings.TrimSpace(leg))
			continue
		}
		if _, hasFile := m["legacyFile"]; hasFile {
			return nil, false
		}
		if _, hasHijack := m["hijack"]; hasHijack {
			return nil, false
		}
		ob, _ := m["outbound"].(string)
		if ob != egressOutboundName && !strings.HasPrefix(ob, egressRouteOutboundPrefix) {
			return nil, false
		}
		for k := range m {
			if k != "outbound" && k != "match" {
				return nil, false
			}
		}
	}
	return legacy, true
}
