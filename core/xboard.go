package core

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mini-agent-shell/panelapi"
)

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// DefaultListen normalizes empty or "::" listen addresses to "0.0.0.0".
func DefaultListen(listen string) string {
	if listen == "" || listen == "::" {
		return "0.0.0.0"
	}
	return listen
}

// EnsureSelfSignedCert creates an ECDSA P-256 self-signed TLS key pair at
// certPath and keyPath if either file does not already exist. ECDSA P-256 avoids
// RSA prime-generation heap spikes on memory-constrained hosts.
func EnsureSelfSignedCert(certPath, keyPath, serverName string) error {
	if certPath == "" || keyPath == "" {
		return fmt.Errorf("cert/key path is empty")
	}
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0755); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialNum, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	tpl := x509.Certificate{
		SerialNumber: serialNum,
		Subject:      pkix.Name{CommonName: serverName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(serverName); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else if serverName != "" {
		tpl.DNSNames = []string{serverName}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEMFile(certPath, "CERTIFICATE", der); err != nil {
		return err
	}
	return writePEMFile(keyPath, "EC PRIVATE KEY", keyDER)
}

func writePEMFile(path, blockType string, bytes []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: bytes}); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ValidateNodeProtocol verifies that the topology node_type matches the protocol
// returned by the Xboard panel API.
func ValidateNodeProtocol(node panelapi.NodeSpec, cfg panelapi.NodeConfig) error {
	norm := func(p string) string {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "vless", "vless-reality", "reality":
			return "vless"
		case "hy2", "hysteria", "hysteria2":
			return "hysteria"
		case "mieru":
			return "mieru"
		case "anytls":
			return "anytls"
		case "ssh", "ssh-tunnel":
			return "ssh"
		default:
			return strings.ToLower(strings.TrimSpace(p))
		}
	}
	if norm(node.NodeType) != norm(cfg.Protocol) {
		return fmt.Errorf("node %s protocol mismatch: topology specifies %q but panel returned %q", node.NodeID, node.NodeType, cfg.Protocol)
	}
	return nil
}

// InboundIRFromNodeConfig translates a panel NodeConfig into a core-agnostic InboundIR.
func InboundIRFromNodeConfig(cfg panelapi.NodeConfig, opts XboardGenerateOptions) (InboundIR, error) {
	var (
		in  InboundIR
		err error
	)
	switch strings.ToLower(cfg.Protocol) {
	case "vless":
		in, err = vlessInboundIR(cfg)
	case "hysteria", "hysteria2":
		if cfg.Version != 0 && cfg.Version != 2 {
			return InboundIR{}, fmt.Errorf("unsupported hysteria version %d", cfg.Version)
		}
		in, err = hy2InboundIR(cfg, opts)
	case "mieru":
		in, err = mieruInboundIR(cfg)
	case "anytls":
		in, err = anytlsInboundIR(cfg, opts)
	case "ssh", "ssh-tunnel":
		in, err = sshInboundIR(cfg, opts)
	default:
		return InboundIR{}, fmt.Errorf("unsupported node protocol %q", cfg.Protocol)
	}
	if err != nil {
		return InboundIR{}, err
	}
	if len(cfg.CoreOverride) > 0 {
		override, err := SanitizeCoreOverride(cfg.CoreOverride)
		if err != nil {
			return InboundIR{}, err
		}
		in.CoreOverride = override
	}
	return in, nil
}

func isRawTCPNetwork(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "raw":
		return true
	default:
		return false
	}
}

func vlessInboundIR(cfg panelapi.NodeConfig) (InboundIR, error) {
	if cfg.ServerPort <= 0 {
		return InboundIR{}, fmt.Errorf("vless server_port is missing")
	}
	tlsCfg := cfg.EffectiveTLSSettings()
	if tlsCfg.PrivateKey == "" {
		return InboundIR{}, fmt.Errorf("vless reality private_key is missing")
	}
	decryption, err := cfg.ResolveVLESSDecryption()
	if err != nil {
		return InboundIR{}, err
	}
	flow := strings.TrimSpace(cfg.Flow)
	if flow == "" && !cfg.FlowDefined && isRawTCPNetwork(cfg.Network) {
		flow = "xtls-rprx-vision"
	}

	serverName := firstNonEmpty(tlsCfg.ServerName, "www.microsoft.com")
	handshakeHost := firstNonEmpty(tlsCfg.Dest, serverName)
	handshakePort := 443
	if tlsCfg.ServerPort.String() != "" {
		if p, err := strconv.Atoi(tlsCfg.ServerPort.String()); err == nil && p > 0 {
			handshakePort = p
		}
	}
	dest := net.JoinHostPort(handshakeHost, strconv.Itoa(handshakePort))
	shortIDs := []string{""}
	if len(tlsCfg.ShortIDs) > 0 {
		shortIDs = tlsCfg.ShortIDs
	} else if tlsCfg.ShortID != "" {
		shortIDs = []string{tlsCfg.ShortID}
	}

	return InboundIR{
		Tag:        "vless-in",
		Protocol:   "vless",
		Listen:     DefaultListen(cfg.ListenIP),
		Port:       cfg.ServerPort,
		Flow:       flow,
		Decryption: decryption,
		Reality: &RealityIR{
			Dest:          dest,
			HandshakeHost: handshakeHost,
			HandshakePort: handshakePort,
			Xver:          tlsCfg.Xver.Uint64(),
			ServerName:    serverName,
			ServerNames:   []string{serverName},
			PrivateKey:    tlsCfg.PrivateKey,
			ShortIDs:      shortIDs,
			Mldsa65Seed:   tlsCfg.Mldsa65Seed,
		},
	}, nil
}

func hy2InboundIR(cfg panelapi.NodeConfig, opts XboardGenerateOptions) (InboundIR, error) {
	if cfg.ServerPort <= 0 {
		return InboundIR{}, fmt.Errorf("hysteria2 server_port is missing")
	}
	outDir := filepath.Dir(opts.Out)
	if outDir == "" {
		outDir = "."
	}
	certPath := opts.CertPath
	if certPath == "" {
		certPath = filepath.Join(outDir, "cert.pem")
	}
	keyPath := opts.KeyPath
	if keyPath == "" {
		keyPath = filepath.Join(outDir, "key.pem")
	}
	tlsCfg := cfg.EffectiveTLSSettings()
	serverName := firstNonEmpty(cfg.ServerName, tlsCfg.ServerName, "bing.com")
	if err := EnsureSelfSignedCert(certPath, keyPath, serverName); err != nil {
		return InboundIR{}, err
	}

	var obfsType, obfsPassword string
	if cfg.Obfs != "" && cfg.ObfsPassword != "" {
		obfsType = cfg.Obfs
		obfsPassword = cfg.ObfsPassword
	}

	return InboundIR{
		Tag:      "hy2-in",
		Protocol: "hysteria2",
		Listen:   DefaultListen(cfg.ListenIP),
		Port:     cfg.ServerPort,
		TLS: &TLSIR{
			ServerName: serverName,
			ALPN:       []string{"h3"},
			CertPath:   certPath,
			KeyPath:    keyPath,
		},
		UpMbps:                cfg.UpMbps,
		DownMbps:              cfg.DownMbps,
		IgnoreClientBandwidth: cfg.IgnoreClientBandwidth,
		ObfsType:              obfsType,
		ObfsPassword:          obfsPassword,
	}, nil
}

func parseMieruTransports(raw string) ([]string, error) {
	v := strings.ToUpper(strings.TrimSpace(raw))
	if v == "" || v == "TCP" {
		return []string{"TCP"}, nil
	}
	if v == "UDP" {
		return []string{"UDP"}, nil
	}
	if v == "BOTH" || v == "ALL" || v == "TCP+UDP" || v == "UDP+TCP" || v == "TCP/UDP" || v == "UDP/TCP" {
		return []string{"TCP", "UDP"}, nil
	}
	var out []string
	seen := make(map[string]bool, 2)
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '+' || r == '/' || r == ' ' }) {
		if part != "TCP" && part != "UDP" {
			return nil, fmt.Errorf("unsupported mieru transport %q", raw)
		}
		if !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		return []string{"TCP"}, nil
	}
	return out, nil
}

func mieruInboundIR(cfg panelapi.NodeConfig) (InboundIR, error) {
	ms := cfg.EffectiveMieruSettings()
	transports, err := parseMieruTransports(ms.Transport)
	if err != nil {
		return InboundIR{}, err
	}

	var bindings []MieruPortBindingIR
	for _, b := range cfg.PortBindings {
		if b.Protocol != "TCP" && b.Protocol != "UDP" {
			return InboundIR{}, fmt.Errorf("invalid mieru binding protocol")
		}
		if b.PortRange != "" {
			if a, z, ok := strings.Cut(b.PortRange, "-"); ok {
				l, err1 := strconv.Atoi(a)
				h, err2 := strconv.Atoi(z)
				if err1 != nil || err2 != nil || l < 1 || h < l || h > 65535 || b.Port != 0 {
					return InboundIR{}, fmt.Errorf("invalid mieru port range")
				}
			} else {
				p, err := strconv.Atoi(b.PortRange)
				if err != nil || p < 1 || p > 65535 || b.Port != 0 {
					return InboundIR{}, fmt.Errorf("invalid mieru port range")
				}
				b.Port = p
				b.PortRange = ""
			}
		} else if b.Port < 1 || b.Port > 65535 {
			return InboundIR{}, fmt.Errorf("invalid mieru binding port")
		}
		bindings = append(bindings, MieruPortBindingIR(b))
	}
	if len(bindings) == 0 && ms.PortRange != "" {
		for _, tok := range strings.Split(ms.PortRange, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if strings.Contains(tok, "-") {
				for _, tr := range transports {
					bindings = append(bindings, MieruPortBindingIR{
						PortRange: tok,
						Protocol:  tr,
					})
				}
			} else {
				p, err := strconv.Atoi(tok)
				if err != nil || p < 1 || p > 65535 {
					return InboundIR{}, fmt.Errorf("invalid mieru port %q", tok)
				}
				for _, tr := range transports {
					bindings = append(bindings, MieruPortBindingIR{
						Port:     p,
						Protocol: tr,
					})
				}
			}
		}
	}
	if len(bindings) == 0 {
		if cfg.ServerPort <= 0 || cfg.ServerPort > 65535 {
			return InboundIR{}, fmt.Errorf("mieru server_port or port_range is missing")
		}
		for _, tr := range transports {
			bindings = append(bindings, MieruPortBindingIR{
				Port:     cfg.ServerPort,
				Protocol: tr,
			})
		}
	}

	primaryPort := cfg.ServerPort
	if primaryPort <= 0 && len(bindings) > 0 {
		primaryPort = bindings[0].Port
	}

	return InboundIR{
		Tag:      "mieru-in",
		Protocol: "mieru",
		Listen:   DefaultListen(cfg.ListenIP),
		Port:     primaryPort,
		Mieru: &MieruIR{
			PortBindings:   bindings,
			MTU:            ms.MTU,
			TrafficPattern: ms.TrafficPattern,
		},
	}, nil
}

func anytlsInboundIR(cfg panelapi.NodeConfig, opts XboardGenerateOptions) (InboundIR, error) {
	if cfg.ServerPort <= 0 || cfg.ServerPort > 65535 {
		return InboundIR{}, fmt.Errorf("anytls server_port is missing")
	}
	as := cfg.EffectiveAnyTLSSettings()
	tlsCfg := cfg.EffectiveTLSSettings()
	serverName := firstNonEmpty(as.ServerName, "bing.com")

	inb := InboundIR{
		Tag:           "anytls-in",
		Protocol:      "anytls",
		Listen:        DefaultListen(cfg.ListenIP),
		Port:          cfg.ServerPort,
		PaddingScheme: as.PaddingScheme,
	}

	if tlsCfg.PrivateKey != "" {
		handshakeHost := firstNonEmpty(tlsCfg.Dest, serverName)
		handshakePort := 443
		if tlsCfg.ServerPort.String() != "" {
			if p, err := strconv.Atoi(tlsCfg.ServerPort.String()); err == nil && p > 0 {
				handshakePort = p
			}
		}
		shortIDs := []string{""}
		if len(tlsCfg.ShortIDs) > 0 {
			shortIDs = tlsCfg.ShortIDs
		} else if tlsCfg.ShortID != "" {
			shortIDs = []string{tlsCfg.ShortID}
		}
		inb.Reality = &RealityIR{
			Dest:          net.JoinHostPort(handshakeHost, strconv.Itoa(handshakePort)),
			HandshakeHost: handshakeHost,
			HandshakePort: handshakePort,
			Xver:          tlsCfg.Xver.Uint64(),
			ServerName:    serverName,
			ServerNames:   []string{serverName},
			PrivateKey:    tlsCfg.PrivateKey,
			ShortIDs:      shortIDs,
			Mldsa65Seed:   tlsCfg.Mldsa65Seed,
		}
		return inb, nil
	}

	outDir := filepath.Dir(opts.Out)
	if outDir == "" {
		outDir = "."
	}
	certPath := opts.CertPath
	if certPath == "" {
		certPath = filepath.Join(outDir, "cert.pem")
	}
	keyPath := opts.KeyPath
	if keyPath == "" {
		keyPath = filepath.Join(outDir, "key.pem")
	}
	if err := EnsureSelfSignedCert(certPath, keyPath, serverName); err != nil {
		return InboundIR{}, err
	}
	inb.TLS = &TLSIR{
		ServerName: serverName,
		CertPath:   certPath,
		KeyPath:    keyPath,
	}
	return inb, nil
}

func sshInboundIR(cfg panelapi.NodeConfig, opts XboardGenerateOptions) (InboundIR, error) {
	if cfg.ServerPort <= 0 || cfg.ServerPort > 65535 {
		return InboundIR{}, fmt.Errorf("ssh server_port is missing")
	}
	hostKeyPath := strings.TrimSpace(opts.KeyPath)
	if hostKeyPath == "" && strings.TrimSpace(opts.Out) != "" {
		outDir := filepath.Dir(opts.Out)
		if outDir == "" {
			outDir = "."
		}
		hostKeyPath = filepath.Join(outDir, "ssh_host_ed25519_key")
	}
	return InboundIR{
		Tag:      "ssh-in",
		Protocol: "ssh",
		Listen:   DefaultListen(cfg.ListenIP),
		Port:     cfg.ServerPort,
		SSH: &SSHIR{
			HostKeyPath: hostKeyPath, HostPrivateKey: cfg.HostPrivateKey,
		},
	}, nil
}

// OutboundIRFromNodeSpec translates a topology node's Shadowsocks outbound spec into OutboundIR.
func OutboundIRFromNodeSpec(node panelapi.NodeSpec) OutboundIR {
	return OutboundIR{
		Tag:        node.OutboundTag(),
		Protocol:   "shadowsocks",
		Server:     node.Outbound.Server,
		Port:       node.Outbound.ServerPort,
		Method:     cmp.Or(node.Outbound.Method, node.Outbound.Cipher),
		Password:   node.Outbound.Password,
		Plugin:     node.Outbound.Plugin,
		PluginOpts: node.Outbound.PluginOpts,
	}
}

// Socks5OutboundIRFromNodeSpec translates a topology node's SOCKS5 outbound spec into OutboundIR.
func Socks5OutboundIRFromNodeSpec(node panelapi.NodeSpec) OutboundIR {
	return OutboundIR{
		Tag:      node.OutboundTag(),
		Protocol: "socks5",
		Server:   strings.TrimSpace(node.Outbound.Server),
		Port:     node.Outbound.ServerPort,
		Username: node.Outbound.Username,
		Password: node.Outbound.Password,
	}
}

// BuildConfigIRFromInbounds wraps one or more normalized inbounds with standard
// direct/block outbounds and a "direct" final route.
func BuildConfigIRFromInbounds(inbounds []InboundIR) ConfigIR {
	return ConfigIR{
		LogLevel: "warning",
		Inbounds: inbounds,
		Outbounds: []OutboundIR{
			{Tag: "direct", Protocol: "direct"},
			{Tag: "block", Protocol: "block"},
		},
		FinalOutbound: "direct",
	}
}

// BuildSingleNodeIR converts one panel NodeConfig into a standalone ConfigIR.
func BuildSingleNodeIR(cfg panelapi.NodeConfig, opts XboardGenerateOptions) (ConfigIR, error) {
	inbound, err := InboundIRFromNodeConfig(cfg, opts)
	if err != nil {
		return ConfigIR{}, err
	}
	return BuildConfigIRFromInbounds([]InboundIR{inbound}), nil
}

// BuildTopologyConfigIR validates topology + panel node configs and assembles a
// multi-node ConfigIR with per-node inbound/outbound isolation.
func BuildTopologyConfigIR(topology panelapi.Topology, nodeConfigs map[string]panelapi.NodeConfig, out, certPath, keyPath string) (ConfigIR, error) {
	if err := topology.Validate(); err != nil {
		return ConfigIR{}, err
	}
	inbounds := make([]InboundIR, 0, len(topology.Nodes))
	outbounds := []OutboundIR{
		{Tag: "direct", Protocol: "direct"},
		{Tag: "block", Protocol: "block"},
	}
	routes := make([]RouteRuleIR, 0, len(topology.Nodes))
	for _, node := range topology.Nodes {
		cfg, ok := nodeConfigs[node.Key()]
		if !ok {
			return ConfigIR{}, fmt.Errorf("missing panel config for node %s", node.Key())
		}
		if err := ValidateNodeProtocol(node, cfg); err != nil {
			return ConfigIR{}, err
		}
		nodeOpts := XboardGenerateOptions{Out: out, CertPath: certPath, KeyPath: keyPath}
		nodeMode := NormalizeNodeMode(node.NodeType)
		if len(topology.Nodes) > 1 && (nodeMode == "hy2" || nodeMode == "anytls") {
			base := filepath.Dir(out)
			nodeOpts.CertPath = filepath.Join(base, "cert-"+node.NodeID+".pem")
			nodeOpts.KeyPath = filepath.Join(base, "key-"+node.NodeID+".pem")
		}
		inbound, err := InboundIRFromNodeConfig(cfg, nodeOpts)
		if err != nil {
			return ConfigIR{}, fmt.Errorf("build node %s inbound: %w", node.Key(), err)
		}
		inbound.Tag = node.InboundTag()
		if strings.TrimSpace(node.Listen) != "" {
			inbound.Listen = strings.TrimSpace(node.Listen)
		}
		inbounds = append(inbounds, inbound)

		outTag := node.OutboundTag()
		switch strings.ToLower(strings.TrimSpace(node.Outbound.Type)) {
		case "direct":
			outTag = "direct"
		case "shadowsocks", "ss":
			outbounds = append(outbounds, OutboundIRFromNodeSpec(node))
		case "socks5", "socks":
			outbounds = append(outbounds, Socks5OutboundIRFromNodeSpec(node))
		default:
			return ConfigIR{}, fmt.Errorf("outbound %q requires a V2 companion", node.Outbound.Type)
		}
		routes = append(routes, RouteRuleIR{
			InboundTag:  node.InboundTag(),
			OutboundTag: outTag,
		})
	}
	return ConfigIR{
		LogLevel:      "warning",
		Inbounds:      inbounds,
		Outbounds:     outbounds,
		Routes:        routes,
		FinalOutbound: "block",
	}, nil
}

// FetchXboardConfigIR pulls single- or dual-node settings from Xboard and returns
// the resolved node mode together with the normalized ConfigIR.
func FetchXboardConfigIR(ctx context.Context, opts XboardGenerateOptions) (string, ConfigIR, error) {
	mode := NormalizeNodeMode(opts.NodeMode)
	if mode == "" || mode == "auto" {
		mode = NormalizeNodeMode(opts.PanelNodeType)
	}
	if mode == "" || mode == "auto" {
		mode = "vless"
	}
	var inbounds []InboundIR
	switch mode {
	case "vless":
		id := firstNonEmpty(opts.VLESSNodeID, opts.PanelNodeID)
		if id == "" {
			return "", ConfigIR{}, fmt.Errorf("vless mode requires --panel-node-id or --vless-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "vless").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbound, err := InboundIRFromNodeConfig(cfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbounds = append(inbounds, inbound)
	case "hy2":
		id := firstNonEmpty(opts.HY2NodeID, opts.PanelNodeID)
		if id == "" {
			return "", ConfigIR{}, fmt.Errorf("hy2 mode requires --panel-node-id or --hy2-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "hysteria").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbound, err := InboundIRFromNodeConfig(cfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbounds = append(inbounds, inbound)
	case "both":
		vlessID := firstNonEmpty(opts.VLESSNodeID, opts.PanelNodeID)
		hy2ID := opts.HY2NodeID
		if vlessID == "" || hy2ID == "" {
			return "", ConfigIR{}, fmt.Errorf("both mode requires --vless-node-id and --hy2-node-id")
		}
		vlessCfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, vlessID, "vless").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, fmt.Errorf("fetch vless node config: %w", err)
		}
		hy2Cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, hy2ID, "hysteria").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, fmt.Errorf("fetch hy2 node config: %w", err)
		}
		vlessInbound, err := InboundIRFromNodeConfig(vlessCfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		hy2Inbound, err := InboundIRFromNodeConfig(hy2Cfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbounds = append(inbounds, vlessInbound, hy2Inbound)
	case "mieru":
		id := firstNonEmpty(opts.MieruNodeID, opts.PanelNodeID)
		if id == "" {
			return "", ConfigIR{}, fmt.Errorf("mieru mode requires --panel-node-id or --mieru-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "mieru").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbound, err := InboundIRFromNodeConfig(cfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbounds = append(inbounds, inbound)
	case "anytls":
		id := firstNonEmpty(opts.AnyTLSNodeID, opts.PanelNodeID)
		if id == "" {
			return "", ConfigIR{}, fmt.Errorf("anytls mode requires --panel-node-id or --anytls-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "anytls").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbound, err := InboundIRFromNodeConfig(cfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbounds = append(inbounds, inbound)
	case "ssh":
		id := firstNonEmpty(opts.SSHNodeID, opts.PanelNodeID)
		if id == "" {
			return "", ConfigIR{}, fmt.Errorf("ssh mode requires --panel-node-id or --ssh-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "ssh").FetchNodeConfig(ctx)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbound, err := InboundIRFromNodeConfig(cfg, opts)
		if err != nil {
			return "", ConfigIR{}, err
		}
		inbounds = append(inbounds, inbound)
	default:
		return "", ConfigIR{}, fmt.Errorf("--node-mode must be vless, hy2, both, mieru, anytls, or ssh")
	}
	return mode, BuildConfigIRFromInbounds(inbounds), nil
}

// FetchTopologyConfigIR pulls each topology node's config from the panel and
// returns the assembled ConfigIR.
func FetchTopologyConfigIR(ctx context.Context, panelURL, panelToken string, topology panelapi.Topology, out, certPath, keyPath string) (ConfigIR, error) {
	if err := topology.Validate(); err != nil {
		return ConfigIR{}, err
	}
	nodeConfigs := make(map[string]panelapi.NodeConfig, len(topology.Nodes))
	for _, node := range topology.Nodes {
		cfg, err := panelapi.NewClient(panelURL, panelToken, node.NodeID, node.PanelNodeType()).FetchNodeConfig(ctx)
		if err != nil {
			return ConfigIR{}, fmt.Errorf("fetch node %s: %w", node.Key(), err)
		}
		nodeConfigs[node.Key()] = cfg
	}
	return BuildTopologyConfigIR(topology, nodeConfigs, out, certPath, keyPath)
}

// GenerateXboardConfig fetches Xboard node config(s), encodes them using the
// active core driver, and writes the generated config (and optional node mode) to disk.
func GenerateXboardConfig(ctx context.Context, driver Driver, opts XboardGenerateOptions) (string, error) {
	if driver == nil {
		return "", fmt.Errorf("driver is nil")
	}
	mode, ir, err := FetchXboardConfigIR(ctx, opts)
	if err != nil {
		return "", err
	}
	data, err := driver.MarshalConfig(ir)
	if err != nil {
		return "", err
	}
	if err := writePrivateFile(opts.Out, data); err != nil {
		return "", err
	}
	if opts.NodeTypeOutPath != "" {
		if err := writePrivateFile(opts.NodeTypeOutPath, []byte(mode+"\n")); err != nil {
			return "", err
		}
	}
	return mode, nil
}

// GenerateTopologyConfig fetches all topology node configs from the panel, encodes
// the multi-node ConfigIR using driver.MarshalConfig, and writes it to out.
func GenerateTopologyConfig(ctx context.Context, driver Driver, panelURL, panelToken string, topology panelapi.Topology, out, certPath, keyPath string) error {
	if driver == nil {
		return fmt.Errorf("driver is nil")
	}
	ir, err := FetchTopologyConfigIR(ctx, panelURL, panelToken, topology, out, certPath, keyPath)
	if err != nil {
		return err
	}
	data, err := driver.MarshalConfig(ir)
	if err != nil {
		return err
	}
	return writePrivateFile(out, data)
}

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
