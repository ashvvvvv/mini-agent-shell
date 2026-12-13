package core

import (
	"crypto/tls"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mini-agent-shell/panelapi"
)

func TestBuildSingleNodeIR_VLESSRealityAndMLKEM(t *testing.T) {
	cfg := panelapi.NodeConfig{
		Protocol:   "vless",
		ListenIP:   "::",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
		Encryption: "mlkem768x25519plus",
		EncryptionSettings: panelapi.EncryptionSettings{
			Mode:          "native",
			Ticket:        "600s",
			ServerPadding: "100-111-1111",
			PrivateKey:    "test-pq-key",
		},
		TLSSettings: panelapi.TLSSettings{
			ServerName:  "www.microsoft.com",
			Dest:        "www.microsoft.com",
			ServerPort:  "443",
			ShortID:     "1a2b3c4d",
			PrivateKey:  "reality-priv-key",
			Mldsa65Seed: "mldsa-seed-val",
			Xver:        "1",
		},
	}

	ir, err := BuildSingleNodeIR(cfg, XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "config.json")})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR: %v", err)
	}
	if ir.FinalOutbound != "direct" {
		t.Fatalf("FinalOutbound = %q, want direct", ir.FinalOutbound)
	}
	if len(ir.Inbounds) != 1 {
		t.Fatalf("len(Inbounds) = %d, want 1", len(ir.Inbounds))
	}
	in := ir.Inbounds[0]
	if in.Protocol != "vless" || in.Listen != "0.0.0.0" || in.Port != 443 {
		t.Fatalf("unexpected inbound basics: %+v", in)
	}
	wantDec := "mlkem768x25519plus.native.600s.100-111-1111.test-pq-key"
	if in.Decryption != wantDec {
		t.Fatalf("Decryption = %q, want %q", in.Decryption, wantDec)
	}
	if in.Flow != "xtls-rprx-vision" {
		t.Fatalf("Flow = %q, want xtls-rprx-vision", in.Flow)
	}
	if in.Reality == nil {
		t.Fatal("Reality is nil")
	}
	if in.Reality.Dest != "www.microsoft.com:443" {
		t.Fatalf("Reality.Dest = %q, want www.microsoft.com:443", in.Reality.Dest)
	}
	if in.Reality.Mldsa65Seed != "mldsa-seed-val" {
		t.Fatalf("Reality.Mldsa65Seed = %q, want mldsa-seed-val", in.Reality.Mldsa65Seed)
	}
	if len(in.Reality.ShortIDs) != 1 || in.Reality.ShortIDs[0] != "1a2b3c4d" {
		t.Fatalf("Reality.ShortIDs = %#v, want [1a2b3c4d]", in.Reality.ShortIDs)
	}
	if in.Reality.Xver != 1 {
		t.Fatalf("Reality.Xver = %d, want 1", in.Reality.Xver)
	}
}

func TestBuildSingleNodeIR_Hysteria2AndECDSACert(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := panelapi.NodeConfig{
		Protocol:              "hysteria2",
		ListenIP:              "127.0.0.1",
		ServerPort:            8443,
		Version:               2,
		ServerName:            "hy2.example.com",
		UpMbps:                150,
		DownMbps:              300,
		IgnoreClientBandwidth: true,
		Obfs:                  "salamander",
		ObfsPassword:          "pw123",
	}

	ir, err := BuildSingleNodeIR(cfg, XboardGenerateOptions{Out: filepath.Join(tmpDir, "config.json")})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR: %v", err)
	}
	if len(ir.Inbounds) != 1 {
		t.Fatalf("len(Inbounds) = %d, want 1", len(ir.Inbounds))
	}
	in := ir.Inbounds[0]
	if in.Protocol != "hysteria2" || in.ObfsType != "salamander" || in.ObfsPassword != "pw123" {
		t.Fatalf("unexpected hy2 inbound: %+v", in)
	}
	if in.UpMbps != 150 || in.DownMbps != 300 || !in.IgnoreClientBandwidth {
		t.Fatalf("unexpected hy2 bandwidth fields: %+v", in)
	}
	if in.TLS == nil {
		t.Fatal("TLS is nil")
	}
	wantCert := filepath.Join(tmpDir, "cert.pem")
	wantKey := filepath.Join(tmpDir, "key.pem")
	if in.TLS.CertPath != wantCert || in.TLS.KeyPath != wantKey {
		t.Fatalf("cert/key = (%q, %q), want (%q, %q)", in.TLS.CertPath, in.TLS.KeyPath, wantCert, wantKey)
	}
	if _, err := tls.LoadX509KeyPair(in.TLS.CertPath, in.TLS.KeyPath); err != nil {
		t.Fatalf("tls.LoadX509KeyPair failed: %v", err)
	}
	keyPEM, err := os.ReadFile(in.TLS.KeyPath)
	if err != nil {
		t.Fatalf("ReadFile key.pem: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		t.Fatalf("unexpected private key PEM block: %#v", block)
	}
}

func TestBuildTopologyConfigIR(t *testing.T) {
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "config.generated.json")

	vlessNode := panelapi.NodeSpec{
		NodeID:   "21",
		NodeType: "vless",
		Outbound: panelapi.OutboundSpec{
			Type:       "shadowsocks",
			Server:     "198.51.100.10",
			ServerPort: 8388,
			Method:     "2022-blake3-aes-128-gcm",
			Password:   "ss-secret",
		},
	}
	hy2Node := panelapi.NodeSpec{
		NodeID:   "22",
		NodeType: "hy2",
		Outbound: panelapi.OutboundSpec{Type: "direct"},
	}
	topology := panelapi.Topology{Nodes: []panelapi.NodeSpec{vlessNode, hy2Node}}

	nodeConfigs := map[string]panelapi.NodeConfig{
		vlessNode.Key(): {
			Protocol:   "vless",
			ServerPort: 443,
			TLSSettings: panelapi.TLSSettings{
				ServerName: "www.microsoft.com",
				PrivateKey: "reality-priv",
			},
		},
		hy2Node.Key(): {
			Protocol:   "hysteria2",
			ServerPort: 8443,
			Version:    2,
			ServerName: "bing.com",
		},
	}

	ir, err := BuildTopologyConfigIR(topology, nodeConfigs, outPath, "", "")
	if err != nil {
		t.Fatalf("BuildTopologyConfigIR: %v", err)
	}
	if ir.FinalOutbound != "block" {
		t.Fatalf("FinalOutbound = %q, want block", ir.FinalOutbound)
	}
	if len(ir.Inbounds) != 2 {
		t.Fatalf("len(Inbounds) = %d, want 2", len(ir.Inbounds))
	}
	hy2In := ir.Inbounds[1]
	wantCert22 := filepath.Join(tmpDir, "cert-22.pem")
	wantKey22 := filepath.Join(tmpDir, "key-22.pem")
	if hy2In.TLS == nil || hy2In.TLS.CertPath != wantCert22 || hy2In.TLS.KeyPath != wantKey22 {
		t.Fatalf("expected per-node hy2 cert paths (%q, %q), got %+v", wantCert22, wantKey22, hy2In.TLS)
	}
	if _, err := tls.LoadX509KeyPair(wantCert22, wantKey22); err != nil {
		t.Fatalf("LoadX509KeyPair(node 22): %v", err)
	}
	if len(ir.Routes) != 2 {
		t.Fatalf("len(Routes) = %d, want 2", len(ir.Routes))
	}
	if ir.Routes[0].InboundTag != "vless-21-in" || ir.Routes[0].OutboundTag != "node-vless-21-out" {
		t.Fatalf("unexpected route[0]: %+v", ir.Routes[0])
	}
	if ir.Routes[1].InboundTag != "hy2-22-in" || ir.Routes[1].OutboundTag != "direct" {
		t.Fatalf("unexpected route[1]: %+v", ir.Routes[1])
	}
	if len(ir.Outbounds) != 3 || ir.Outbounds[2].Protocol != "shadowsocks" || ir.Outbounds[2].Tag != "node-vless-21-out" {
		t.Fatalf("unexpected outbounds: %+v", ir.Outbounds)
	}

	// Protocol mismatch check
	nodeConfigs[vlessNode.Key()] = panelapi.NodeConfig{Protocol: "hysteria2", ServerPort: 443}
	if _, err := BuildTopologyConfigIR(topology, nodeConfigs, outPath, "", ""); err == nil || !strings.Contains(err.Error(), "protocol mismatch") {
		t.Fatalf("expected protocol mismatch error, got %v", err)
	}
}

func TestBuildSingleNodeAndTopologyIR_Mieru(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := panelapi.NodeConfig{
		Protocol:   "mieru",
		ListenIP:   "::",
		ServerPort: 20000,
		ProtocolSettings: map[string]any{
			"transport":  "TCP+UDP",
			"port_range": "20000-20005",
			"mtu":        1400,
		},
	}

	ir, err := BuildSingleNodeIR(cfg, XboardGenerateOptions{Out: filepath.Join(tmpDir, "config.json")})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR mieru: %v", err)
	}
	if len(ir.Inbounds) != 1 {
		t.Fatalf("len(Inbounds) = %d, want 1", len(ir.Inbounds))
	}
	in := ir.Inbounds[0]
	if in.Protocol != "mieru" || in.Tag != "mieru-in" || in.Listen != "0.0.0.0" {
		t.Fatalf("unexpected mieru inbound: %+v", in)
	}
	if in.Mieru == nil || len(in.Mieru.PortBindings) != 2 || in.Mieru.MTU != 1400 {
		t.Fatalf("unexpected mieru settings: %+v", in.Mieru)
	}
	if in.Mieru.PortBindings[0].PortRange != "20000-20005" || in.Mieru.PortBindings[0].Protocol != "TCP" {
		t.Fatalf("unexpected port binding[0]: %+v", in.Mieru.PortBindings[0])
	}
	if in.Mieru.PortBindings[1].PortRange != "20000-20005" || in.Mieru.PortBindings[1].Protocol != "UDP" {
		t.Fatalf("unexpected port binding[1]: %+v", in.Mieru.PortBindings[1])
	}

	mNode := panelapi.NodeSpec{
		NodeID:   "31",
		NodeType: "mieru",
		Outbound: panelapi.OutboundSpec{Type: "direct"},
	}
	topo := panelapi.Topology{Nodes: []panelapi.NodeSpec{mNode}}
	if err := ValidateTopologyCapabilities(topo, BuildCapabilities{BuildID: "vless-direct", VLESSInbound: true}); err == nil {
		t.Fatal("expected ValidateTopologyCapabilities to reject mieru on vless-only build")
	}
	if err := ValidateTopologyCapabilities(topo, BuildCapabilities{BuildID: "mieru-direct", MieruInbound: true, DirectOutbound: true}); err != nil {
		t.Fatalf("ValidateTopologyCapabilities mieru build: %v", err)
	}
}

func TestBuildSingleNodeAndTopologyIR_AnyTLS(t *testing.T) {
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "anytls.json")
	cfg := panelapi.NodeConfig{
		Protocol:      "anytls",
		ListenIP:      "::",
		ServerPort:    8443,
		ServerName:    "anytls.example.com",
		PaddingScheme: []any{"stop=8", "0=30-30", "1=100-400"},
	}
	ir, err := BuildSingleNodeIR(cfg, XboardGenerateOptions{Out: outPath})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR anytls: %v", err)
	}
	in := ir.Inbounds[0]
	if in.Protocol != "anytls" || in.Tag != "anytls-in" || in.Port != 8443 {
		t.Fatalf("unexpected anytls inbound: %+v", in)
	}
	if len(in.PaddingScheme) != 3 || in.PaddingScheme[0] != "stop=8" {
		t.Fatalf("unexpected padding_scheme: %v", in.PaddingScheme)
	}
	if in.TLS == nil || in.TLS.ServerName != "anytls.example.com" {
		t.Fatalf("expected TLS cert for anytls, got %+v", in.TLS)
	}
	if _, err := tls.LoadX509KeyPair(in.TLS.CertPath, in.TLS.KeyPath); err != nil {
		t.Fatalf("LoadX509KeyPair(anytls): %v", err)
	}

	// Topology capability check
	aNode := panelapi.NodeSpec{
		NodeID:   "41",
		NodeType: "anytls",
		Outbound: panelapi.OutboundSpec{Type: "direct"},
	}
	topo := panelapi.Topology{Nodes: []panelapi.NodeSpec{aNode}}
	if err := ValidateTopologyCapabilities(topo, BuildCapabilities{BuildID: "vless-only", VLESSInbound: true}); err == nil {
		t.Fatal("expected ValidateTopologyCapabilities to reject anytls on vless-only build")
	}
	if err := ValidateTopologyCapabilities(topo, BuildCapabilities{BuildID: "singbox", AnyTLSInbound: true, DirectOutbound: true}); err != nil {
		t.Fatalf("ValidateTopologyCapabilities anytls: %v", err)
	}
}

func TestBuildSingleNodeIR_VLESSFlowWithEncryptionAndNetworks(t *testing.T) {
	baseTLS := panelapi.TLSSettings{
		ServerName: "example.com",
		PrivateKey: "reality-priv",
	}

	// 1. VLESS Encryption + REALITY + TCP with unspecified flow -> defaults to xtls-rprx-vision.
	ir1, err := BuildSingleNodeIR(panelapi.NodeConfig{
		Protocol:    "vless",
		ServerPort:  443,
		Network:     "tcp",
		Encryption:  "mlkem768x25519plus.native.600s.testkey",
		TLSSettings: baseTLS,
	}, XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "c1.json")})
	if err != nil {
		t.Fatalf("case 1: %v", err)
	}
	if ir1.Inbounds[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("case 1: Flow = %q, want xtls-rprx-vision", ir1.Inbounds[0].Flow)
	}

	// 2. Explicit empty flow from panel (FlowDefined=true) must be respected.
	ir2, err := BuildSingleNodeIR(panelapi.NodeConfig{
		Protocol:    "vless",
		ServerPort:  443,
		Network:     "tcp",
		Flow:        "",
		FlowDefined: true,
		TLSSettings: baseTLS,
	}, XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "c2.json")})
	if err != nil {
		t.Fatalf("case 2: %v", err)
	}
	if ir2.Inbounds[0].Flow != "" {
		t.Fatalf("case 2: Flow = %q, want empty", ir2.Inbounds[0].Flow)
	}

	// 3. Non-TCP transport (xhttp/ws/grpc) must NOT force xtls-rprx-vision.
	ir3, err := BuildSingleNodeIR(panelapi.NodeConfig{
		Protocol:    "vless",
		ServerPort:  443,
		Network:     "xhttp",
		TLSSettings: baseTLS,
	}, XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "c3.json")})
	if err != nil {
		t.Fatalf("case 3: %v", err)
	}
	if ir3.Inbounds[0].Flow != "" {
		t.Fatalf("case 3: Flow = %q, want empty for xhttp", ir3.Inbounds[0].Flow)
	}
}

func TestBuildSingleNodeAndTopologyIR_SSH(t *testing.T) {
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "ssh.json")
	cfg := panelapi.NodeConfig{
		Protocol:   "ssh",
		ListenIP:   "198.51.100.10",
		ServerPort: 2222,
		HostKey:    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestDummyHostKeyPlaceholder000000000000000",
	}
	ir, err := BuildSingleNodeIR(cfg, XboardGenerateOptions{Out: outPath})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR ssh: %v", err)
	}
	in := ir.Inbounds[0]
	if in.Protocol != "ssh" || in.Tag != "ssh-in" || in.Listen != "198.51.100.10" || in.Port != 2222 {
		t.Fatalf("unexpected ssh inbound: %+v", in)
	}
	wantKeyPath := filepath.Join(tmpDir, "ssh_host_ed25519_key")
	if in.SSH == nil || in.SSH.HostKeyPath != wantKeyPath {
		t.Fatalf("expected SSH.HostKeyPath %q, got %+v", wantKeyPath, in.SSH)
	}

	topo := panelapi.Topology{
		Nodes: []panelapi.NodeSpec{
			{
				NodeID:   "101",
				NodeType: "ssh",
				Listen:   "198.51.100.10",
				Outbound: panelapi.OutboundSpec{
					Type:       "socks5",
					Server:     "127.0.0.1",
					ServerPort: 10801,
				},
			},
		},
	}
	if err := ValidateTopologyCapabilities(topo, BuildCapabilities{BuildID: "vless-only", VLESSInbound: true}); err == nil {
		t.Fatal("expected ValidateTopologyCapabilities to reject ssh on vless-only build")
	}
	if err := ValidateTopologyCapabilities(topo, BuildCapabilities{BuildID: "native-ssh", SSHInbound: true, DirectOutbound: true}); err != nil {
		t.Fatalf("ValidateTopologyCapabilities ssh: %v", err)
	}

	topoIR, err := BuildTopologyConfigIR(topo, map[string]panelapi.NodeConfig{
		"ssh:101": {Protocol: "ssh", ServerPort: 2222},
	}, outPath, "", "/etc/mini-agent-shell/ssh_host_ed25519_key")
	if err != nil {
		t.Fatalf("BuildTopologyConfigIR ssh: %v", err)
	}
	if len(topoIR.Inbounds) != 1 || topoIR.Inbounds[0].Tag != "ssh-101-in" || topoIR.Inbounds[0].Listen != "198.51.100.10" {
		t.Fatalf("unexpected topo ssh inbound: %+v", topoIR.Inbounds)
	}
	if topoIR.Inbounds[0].SSH == nil || topoIR.Inbounds[0].SSH.HostKeyPath != "/etc/mini-agent-shell/ssh_host_ed25519_key" {
		t.Fatalf("unexpected topo ssh host key path: %+v", topoIR.Inbounds[0].SSH)
	}
	if len(topoIR.Outbounds) != 3 || topoIR.Outbounds[2].Protocol != "socks5" || topoIR.Outbounds[2].Port != 10801 {
		t.Fatalf("unexpected topo outbounds: %+v", topoIR.Outbounds)
	}
}
