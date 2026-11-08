package xray

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"
)

type XboardGenerateOptions = core.XboardGenerateOptions

func NormalizeNodeMode(v string) string {
	return core.NormalizeNodeMode(v)
}

func GenerateXboardConfig(ctx context.Context, opts XboardGenerateOptions) (string, error) {
	mode := NormalizeNodeMode(opts.NodeMode)
	if mode == "" || mode == "auto" {
		mode = NormalizeNodeMode(opts.PanelNodeType)
	}
	if mode == "" || mode == "auto" {
		mode = "vless"
	}
	var inbounds []any
	switch mode {
	case "vless":
		id := firstNonEmpty(opts.VLESSNodeID, opts.PanelNodeID)
		if id == "" {
			return "", fmt.Errorf("vless mode requires --panel-node-id or --vless-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "vless").FetchNodeConfig(ctx)
		if err != nil {
			return "", err
		}
		inbound, err := InboundFromNodeConfig(cfg, opts, defaultListen(cfg.ListenIP))
		if err != nil {
			return "", err
		}
		inbounds = append(inbounds, inbound)
	case "hy2":
		id := firstNonEmpty(opts.HY2NodeID, opts.PanelNodeID)
		if id == "" {
			return "", fmt.Errorf("hy2 mode requires --panel-node-id or --hy2-node-id")
		}
		cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, id, "hysteria").FetchNodeConfig(ctx)
		if err != nil {
			return "", err
		}
		inbound, err := InboundFromNodeConfig(cfg, opts, defaultListen(cfg.ListenIP))
		if err != nil {
			return "", err
		}
		inbounds = append(inbounds, inbound)
	case "both":
		vlessID := firstNonEmpty(opts.VLESSNodeID, opts.PanelNodeID)
		hy2ID := opts.HY2NodeID
		if vlessID == "" || hy2ID == "" {
			return "", fmt.Errorf("both mode requires --vless-node-id and --hy2-node-id")
		}
		vlessCfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, vlessID, "vless").FetchNodeConfig(ctx)
		if err != nil {
			return "", fmt.Errorf("fetch vless node config: %w", err)
		}
		hy2Cfg, err := panelapi.NewClient(opts.PanelURL, opts.PanelToken, hy2ID, "hysteria").FetchNodeConfig(ctx)
		if err != nil {
			return "", fmt.Errorf("fetch hy2 node config: %w", err)
		}
		vlessInbound, err := InboundFromNodeConfig(vlessCfg, opts, defaultListen(vlessCfg.ListenIP))
		if err != nil {
			return "", err
		}
		hy2Inbound, err := InboundFromNodeConfig(hy2Cfg, opts, defaultListen(hy2Cfg.ListenIP))
		if err != nil {
			return "", err
		}
		inbounds = append(inbounds, vlessInbound, hy2Inbound)
	default:
		return "", fmt.Errorf("--node-mode must be vless, hy2, or both")
	}
	data, err := BuildXrayConfigFromInbounds(inbounds)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(opts.Out), 0755); err != nil {
		return "", err
	}
	if err := os.WriteFile(opts.Out, data, 0600); err != nil {
		return "", err
	}
	if opts.NodeTypeOutPath != "" {
		if err := os.MkdirAll(filepath.Dir(opts.NodeTypeOutPath), 0755); err != nil {
			return "", err
		}
		if err := os.WriteFile(opts.NodeTypeOutPath, []byte(mode+"\n"), 0600); err != nil {
			return "", err
		}
	}
	return mode, nil
}

func defaultListen(listen string) string {
	if listen == "" || listen == "::" {
		return "0.0.0.0"
	}
	return listen
}

func BuildXrayConfigFromInbounds(inbounds []any) ([]byte, error) {
	root := map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": inbounds,
		"outbounds": []any{
			map[string]any{"protocol": "freedom", "tag": "direct"},
			map[string]any{"protocol": "blackhole", "tag": "block"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"final":          "direct",
		},
	}
	return json.MarshalIndent(root, "", "  ")
}

func BuildXrayConfigFromNode(cfg panelapi.NodeConfig, opts XboardGenerateOptions) ([]byte, error) {
	inbound, err := InboundFromNodeConfig(cfg, opts, defaultListen(cfg.ListenIP))
	if err != nil {
		return nil, err
	}
	return BuildXrayConfigFromInbounds([]any{inbound})
}

func GenerateTopologyConfig(ctx context.Context, panelURL, panelToken string, topology panelapi.Topology, out, certPath, keyPath string) error {
	if err := topology.Validate(); err != nil {
		return err
	}
	var inbounds []any
	outbounds := []any{
		map[string]any{"protocol": "freedom", "tag": "direct"},
		map[string]any{"protocol": "blackhole", "tag": "block"},
	}
	var rules []any
	for _, node := range topology.Nodes {
		cfg, err := panelapi.NewClient(panelURL, panelToken, node.NodeID, node.PanelNodeType()).FetchNodeConfig(ctx)
		if err != nil {
			return fmt.Errorf("fetch node %s: %w", node.Key(), err)
		}
		if err := ValidateNodeProtocol(node, cfg); err != nil {
			return err
		}
		nodeOpts := XboardGenerateOptions{Out: out, CertPath: certPath, KeyPath: keyPath}
		if len(topology.Nodes) > 1 && NormalizeNodeMode(node.NodeType) == "hy2" {
			base := filepath.Dir(out)
			nodeOpts.CertPath = filepath.Join(base, "cert-"+node.NodeID+".pem")
			nodeOpts.KeyPath = filepath.Join(base, "key-"+node.NodeID+".pem")
		}
		inbound, err := InboundFromNodeConfig(cfg, nodeOpts, defaultListen(cfg.ListenIP))
		if err != nil {
			return fmt.Errorf("build node %s inbound: %w", node.Key(), err)
		}
		inbound["tag"] = node.InboundTag()
		inbounds = append(inbounds, inbound)

		outTag := node.OutboundTag()
		switch strings.ToLower(strings.TrimSpace(node.Outbound.Type)) {
		case "direct":
			outTag = "direct"
		case "shadowsocks", "ss":
			outbounds = append(outbounds, OutboundFromNodeSpec(node))
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{node.InboundTag()},
			"outboundTag": outTag,
		})
	}
	root := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
			"final":          "block",
		},
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil {
		return err
	}
	return os.WriteFile(out, data, 0600)
}

func OutboundFromNodeSpec(node panelapi.NodeSpec) map[string]any {
	return map[string]any{
		"protocol": "shadowsocks",
		"tag":      node.OutboundTag(),
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  node.Outbound.Server,
					"port":     node.Outbound.ServerPort,
					"method":   node.Outbound.Method,
					"password": node.Outbound.Password,
				},
			},
		},
	}
}

func InboundFromNodeConfig(cfg panelapi.NodeConfig, opts XboardGenerateOptions, listen string) (map[string]any, error) {
	switch strings.ToLower(cfg.Protocol) {
	case "vless":
		return vlessInboundFromNodeConfig(cfg, listen)
	case "hysteria", "hysteria2":
		if cfg.Version != 0 && cfg.Version != 2 {
			return nil, fmt.Errorf("unsupported hysteria version %d", cfg.Version)
		}
		return hy2InboundFromNodeConfig(cfg, opts, listen)
	default:
		return nil, fmt.Errorf("unsupported node protocol %q", cfg.Protocol)
	}
}

func vlessInboundFromNodeConfig(cfg panelapi.NodeConfig, listen string) (map[string]any, error) {
	if cfg.ServerPort <= 0 {
		return nil, fmt.Errorf("vless server_port is missing")
	}
	tlsCfg := cfg.EffectiveTLSSettings()
	if tlsCfg.PrivateKey == "" {
		return nil, fmt.Errorf("vless reality private_key is missing")
	}
	decryption, err := cfg.ResolveVLESSDecryption()
	if err != nil {
		return nil, err
	}
	flow := cfg.Flow
	if flow == "" && decryption == "none" {
		flow = "xtls-rprx-vision"
	}

	serverName := firstNonEmpty(tlsCfg.ServerName, "www.microsoft.com")
	destHost := firstNonEmpty(tlsCfg.Dest, serverName)
	handshakePort := 443
	if tlsCfg.ServerPort.String() != "" {
		if p, err := strconv.Atoi(tlsCfg.ServerPort.String()); err == nil && p > 0 {
			handshakePort = p
		}
	}
	dest := net.JoinHostPort(destHost, strconv.Itoa(handshakePort))
	shortIDs := []string{""}
	if tlsCfg.ShortID != "" {
		shortIDs = []string{tlsCfg.ShortID}
	}

	realitySettings := map[string]any{
		"show":        false,
		"dest":        dest,
		"xver":        tlsCfg.Xver.Uint64(),
		"serverNames": []string{serverName},
		"privateKey":  tlsCfg.PrivateKey,
		"shortIds":    shortIDs,
	}
	if tlsCfg.Mldsa65Seed != "" {
		realitySettings["mldsa65Seed"] = tlsCfg.Mldsa65Seed
	}

	settings := map[string]any{
		"clients":    []any{},
		"decryption": decryption,
	}
	if flow != "" {
		settings["flow"] = flow
	}

	return map[string]any{
		"tag":      "vless-in",
		"protocol": "vless",
		"listen":   listen,
		"port":     cfg.ServerPort,
		"settings": settings,
		"streamSettings": map[string]any{
			"network":         "tcp",
			"security":        "reality",
			"realitySettings": realitySettings,
		},
	}, nil
}

func hy2InboundFromNodeConfig(cfg panelapi.NodeConfig, opts XboardGenerateOptions, listen string) (map[string]any, error) {
	if cfg.ServerPort <= 0 {
		return nil, fmt.Errorf("hysteria2 server_port is missing")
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
		return nil, err
	}

	streamSettings := map[string]any{
		"network":  "hysteria",
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName": serverName,
			"alpn":       []string{"h3"},
			"certificates": []any{
				map[string]any{
					"certificateFile": certPath,
					"keyFile":         keyPath,
				},
			},
		},
		"hysteriaSettings": map[string]any{
			"version": 2,
		},
	}

	var finalmask map[string]any
	if cfg.Obfs != "" && cfg.ObfsPassword != "" {
		finalmask = map[string]any{
			"udp": []any{
				map[string]any{
					"type":     cfg.Obfs,
					"settings": map[string]any{"password": cfg.ObfsPassword},
				},
			},
		}
	}
	if cfg.UpMbps > 0 || cfg.DownMbps > 0 || cfg.IgnoreClientBandwidth {
		if finalmask == nil {
			finalmask = map[string]any{}
		}
		congestion := "brutal"
		if cfg.IgnoreClientBandwidth && cfg.UpMbps > 0 {
			congestion = "force-brutal"
		}
		qp := map[string]any{
			"congestion": congestion,
		}
		if cfg.UpMbps > 0 {
			qp["brutalUp"] = fmt.Sprintf("%d mbps", cfg.UpMbps)
		}
		if cfg.DownMbps > 0 {
			qp["brutalDown"] = fmt.Sprintf("%d mbps", cfg.DownMbps)
		}
		finalmask["quicParams"] = qp
	}
	if finalmask != nil {
		streamSettings["finalmask"] = finalmask
	}

	in := map[string]any{
		"tag":      "hy2-in",
		"protocol": "hysteria",
		"listen":   listen,
		"port":     cfg.ServerPort,
		"settings": map[string]any{
			"version": 2,
			"clients": []any{},
		},
		"streamSettings": streamSettings,
	}
	if cfg.UpMbps > 0 {
		in["up_mbps"] = cfg.UpMbps
	}
	if cfg.DownMbps > 0 {
		in["down_mbps"] = cfg.DownMbps
	}
	if cfg.IgnoreClientBandwidth {
		in["ignore_client_bandwidth"] = true
	}
	return in, nil
}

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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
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
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(serverName); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{serverName}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certFile, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		certFile.Close()
		return err
	}
	if err := certFile.Close(); err != nil {
		return err
	}
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		keyFile.Close()
		return err
	}
	return keyFile.Close()
}

func ValidateNodeProtocol(node panelapi.NodeSpec, cfg panelapi.NodeConfig) error {
	norm := func(p string) string {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "vless", "vless-reality", "reality":
			return "vless"
		case "hy2", "hysteria", "hysteria2":
			return "hysteria"
		default:
			return strings.ToLower(strings.TrimSpace(p))
		}
	}
	if norm(node.NodeType) != norm(cfg.Protocol) {
		return fmt.Errorf("node %s protocol mismatch: topology specifies %q but panel returned %q", node.NodeID, node.NodeType, cfg.Protocol)
	}
	return nil
}
