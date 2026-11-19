package singbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type fakeSingboxRunner struct {
	checkErr    error
	reloadErr   error
	checkCalls  int
	reloadCalls int
	lastChecked map[string]any
}

func (f *fakeSingboxRunner) CheckConfig(_ context.Context, _ string, configPath string) error {
	f.checkCalls++
	b, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	f.lastChecked = m
	return f.checkErr
}

func (f *fakeSingboxRunner) ReloadExternal(_ context.Context, _ string) error {
	f.reloadCalls++
	return f.reloadErr
}

func TestSingboxAttachModeCheckAtomicWriteReloadAndNoOpSpeedLimit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	initialJSON := `{
		"log": {"level": "warn"},
		"inbounds": [
			{
				"type": "vless",
				"tag": "vless-in",
				"listen": "::",
				"listen_port": 443,
				"users": [],
				"tls": {
					"enabled": true,
					"server_name": "www.microsoft.com",
					"reality": {
						"enabled": true,
						"handshake": {"server": "www.microsoft.com", "server_port": 443},
						"private_key": "priv",
						"short_id": ["abcd"]
					}
				}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"rules": [], "final": "direct"}
	}`
	if err := os.WriteFile(cfgPath, []byte(initialJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeSingboxRunner{}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath: cfgPath,
		BinaryPath: "sing-box",
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	// 1. Initial sync -> must validate via `sing-box check`, atomically rewrite config, and reload.
	u1UUID := "b831381d-6324-4d53-ad4f-8cda48b30811"
	u1 := panelapi.User{ID: 301, UUID: u1UUID, SpeedLimit: 50}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}
	if runner.checkCalls != 1 || runner.reloadCalls != 1 {
		t.Fatalf("check=%d reload=%d, want 1/1", runner.checkCalls, runner.reloadCalls)
	}

	// Verify config on disk has u1 with auto-detected xtls-rprx-vision flow & preserved REALITY TLS.
	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var diskCfg map[string]any
	if err := json.Unmarshal(diskBytes, &diskCfg); err != nil {
		t.Fatal(err)
	}
	inb0 := diskCfg["inbounds"].([]any)[0].(map[string]any)
	users := inb0["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("expected 1 user on disk, got %#v", users)
	}
	uObj := users[0].(map[string]any)
	if uObj["name"] != u1UUID || uObj["uuid"] != u1UUID || uObj["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected vless user entry: %#v", uObj)
	}

	// 2. Speed-limit-only change must NOT rewrite config, check, or reload!
	u1Faster := panelapi.User{ID: 301, UUID: u1UUID, SpeedLimit: 200}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Faster}); err != nil {
		t.Fatalf("ApplyEngine speed limit only: %v", err)
	}
	if runner.checkCalls != 1 || runner.reloadCalls != 1 {
		t.Fatalf("expected 0 check/reload on speed-limit-only update, got check=%d reload=%d", runner.checkCalls, runner.reloadCalls)
	}

	// 3. Removing all users -> emits fail-closed __empty_ placeholder user.
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatalf("ApplyEngine empty: %v", err)
	}
	if runner.checkCalls != 2 || runner.reloadCalls != 2 {
		t.Fatalf("check=%d reload=%d, want 2/2", runner.checkCalls, runner.reloadCalls)
	}
	diskBytes, _ = os.ReadFile(cfgPath)
	_ = json.Unmarshal(diskBytes, &diskCfg)
	emptyUsers := diskCfg["inbounds"].([]any)[0].(map[string]any)["users"].([]any)
	if len(emptyUsers) != 1 || !strings.HasPrefix(emptyUsers[0].(map[string]any)["name"].(string), "__empty_") {
		t.Fatalf("expected __empty_ placeholder user, got %#v", emptyUsers)
	}
}

func TestSingboxNativePerUserAuthUserEgressAndCleanDetach(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	initialJSON := `{
		"inbounds": [
			{"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443, "users": []},
			{"type": "hysteria2", "tag": "hy2-in", "listen": "::", "listen_port": 443, "users": []}
		],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "socks", "tag": "mini-agent-shell-u-stale", "server": "127.0.0.1", "server_port": 9999}
		],
		"route": {
			"rules": [
				{"action": "sniff"},
				{"inbound": ["vless-in"], "auth_user": ["stale"], "outbound": "mini-agent-shell-u-stale"},
				{"ip_is_private": true, "action": "reject"}
			],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(initialJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeSingboxRunner{}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath: cfgPath,
		BinaryPath: "sing-box",
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            10809,
			Username:        "sh_static",
			Password:        "sh_secret",
			UserPassthrough: true,
		},
		HY2Tuning: core.HY2Tuning{
			Enabled:               true,
			UpMbps:                150,
			DownMbps:              300,
			IgnoreClientBandwidth: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	u1 := panelapi.User{ID: 1, UUID: "uuid-1", SpeedLimit: 50}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{
		"vless-in": {u1},
		"hy2-in":   {u1},
	}); err != nil {
		t.Fatalf("ApplyEngineByInbound: %v", err)
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(diskBytes, &cfg); err != nil {
		t.Fatal(err)
	}

	// Verify HY2Tuning was applied to hysteria2 inbound.
	hy2In := cfg["inbounds"].([]any)[1].(map[string]any)
	if int(hy2In["up_mbps"].(float64)) != 150 || int(hy2In["down_mbps"].(float64)) != 300 || hy2In["ignore_client_bandwidth"] != true {
		t.Fatalf("HY2Tuning not applied: %#v", hy2In)
	}

	// Verify stale outbound removed and 2 namespaced per-user SOCKS5 outbounds added.
	outs := cfg["outbounds"].([]any)
	if len(outs) != 3 { // direct + vless-in|uuid-1 + hy2-in|uuid-1
		t.Fatalf("expected 3 outbounds (direct + 2 per-user), got %#v", outs)
	}
	out1 := outs[1].(map[string]any)
	out2 := outs[2].(map[string]any)
	if out1["type"] != "socks" || out1["username"] != "vless-in|uuid-1" || out1["password"] != "sh_secret" {
		t.Fatalf("unexpected outbound 1: %#v", out1)
	}
	if out2["type"] != "socks" || out2["username"] != "hy2-in|uuid-1" || out2["password"] != "sh_secret" {
		t.Fatalf("unexpected outbound 2: %#v", out2)
	}

	// Verify leading `action: "sniff"` rule remained at index 0, followed by our 2 auth_user rules,
	// followed by the original `ip_is_private` reject rule!
	rules := cfg["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 4 {
		t.Fatalf("expected 4 route rules, got %#v", rules)
	}
	if rules[0].(map[string]any)["action"] != "sniff" {
		t.Fatalf("rule[0] should stay sniff, got %#v", rules[0])
	}
	r1 := rules[1].(map[string]any)
	if r1["auth_user"].([]any)[0] != "vless-in|uuid-1" {
		t.Fatalf("unexpected rule[1]: %#v", r1)
	}
	if rules[3].(map[string]any)["action"] != "reject" {
		t.Fatalf("rule[3] should keep user reject rule, got %#v", rules[3])
	}

	// PollStats must be a no-op in UserPassthrough mode.
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats: %v", err)
	}

	// Close() must cleanly detach mini-agent-shell-* outbounds & rules from disk and reload.
	if err := engine.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if runner.checkCalls != 2 || runner.reloadCalls != 2 {
		t.Fatalf("expected detach check+reload on Close, got check=%d reload=%d", runner.checkCalls, runner.reloadCalls)
	}
	cleanBytes, _ := os.ReadFile(cfgPath)
	var cleanCfg map[string]any
	_ = json.Unmarshal(cleanBytes, &cleanCfg)
	if len(cleanCfg["outbounds"].([]any)) != 1 {
		t.Fatalf("expected only direct outbound after Close detach, got %#v", cleanCfg["outbounds"])
	}
	if len(cleanCfg["route"].(map[string]any)["rules"].([]any)) != 2 {
		t.Fatalf("expected only sniff + reject rules after Close detach, got %#v", cleanCfg["route"].(map[string]any)["rules"])
	}
}

func TestSingboxClashAPIConnectionsMetricsAndBaselineSeed(t *testing.T) {
	// Start a minimal raw TCP mock Clash API server verifying Bearer auth.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mu sync.Mutex
	responseBody := `{
		"connections": [
			{
				"id": "conn-pre",
				"upload": 10000,
				"download": 20000,
				"metadata": {"inbound": "vless-in", "user": "uuid-301"}
			}
		]
	}`
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				authOK := false
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimSpace(line)
					if trimmed == "" {
						break
					}
					if strings.EqualFold(trimmed, "Authorization: Bearer topsecret") {
						authOK = true
					}
				}
				if !authOK {
					_, _ = conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
					return
				}
				mu.Lock()
				body := responseBody
				mu.Unlock()
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				_, _ = conn.Write([]byte(resp))
			}(c)
		}
	}()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"experimental": {
			"clash_api": {
				"external_controller": %q,
				"secret": "topsecret"
			}
		},
		"inbounds": [
			{"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443, "users": []}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`, ln.Addr().String())
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	userMgr := core.NewUserManager(0)
	_ = userMgr.ApplyEngine(nil, []panelapi.User{{ID: 301, UUID: "uuid-301"}})
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath: cfgPath,
		BinaryPath: "sing-box",
	}, hook, &fakeSingboxRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	// 1. Poll immediately -> seeded pre-attach bytes (10000/20000) must NOT be billed!
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats initial: %v", err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 delta for seeded pre-attach connection, got %v", snap)
	}

	// 2. Existing connection grows (+500/+1200) and a new connection opens (+300/+700).
	mu.Lock()
	responseBody = `{
		"connections": [
			{
				"id": "conn-pre",
				"upload": 10500,
				"download": 21200,
				"metadata": {"inbound": "vless-in", "user": "uuid-301"}
			},
			{
				"id": "conn-new",
				"upload": 300,
				"download": 700,
				"metadata": {"inbound": "vless-in", "user": "uuid-301"}
			}
		]
	}`
	mu.Unlock()

	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats delta: %v", err)
	}
	delta := hook.SnapshotDelta()
	if got := delta["vless-in"]["301"]; got != [2]int64{800, 1900} {
		t.Fatalf("delta[vless-in][301] = %v, want [800 1900]", got)
	}
}

func TestSingboxMarshalConfigIRDualVLESSAndHY2AndTopology(t *testing.T) {
	tmpDir := t.TempDir()
	vlessCfg := panelapi.NodeConfig{
		Protocol:   "vless",
		ListenIP:   "0.0.0.0",
		ServerPort: 443,
		TLSSettings: panelapi.TLSSettings{
			ServerName: "www.microsoft.com",
			Dest:       "www.microsoft.com",
			ServerPort: panelapi.StringInt("443"),
			PrivateKey: "reality-priv",
			ShortID:    "1234",
		},
	}
	hy2Cfg := panelapi.NodeConfig{
		Protocol:              "hysteria",
		Version:               2,
		ListenIP:              "0.0.0.0",
		ServerPort:            443,
		ServerName:            "example.com",
		UpMbps:                100,
		DownMbps:              200,
		IgnoreClientBandwidth: true,
		Obfs:                  "salamander",
		ObfsPassword:          "obfs-pass",
	}

	topo := panelapi.Topology{
		Nodes: []panelapi.NodeSpec{
			{
				NodeID:   "21",
				NodeType: "vless",
				Outbound: panelapi.OutboundSpec{
					Type:       "shadowsocks",
					Server:     "198.51.100.10",
					ServerPort: 8388,
					Method:     "2022-blake3-aes-128-gcm",
					Password:   "ss-key",
				},
			},
			{
				NodeID:   "22",
				NodeType: "hysteria",
				Outbound: panelapi.OutboundSpec{Type: "direct"},
			},
		},
	}
	ir, err := core.BuildTopologyConfigIR(topo, map[string]panelapi.NodeConfig{
		topo.Nodes[0].Key(): vlessCfg,
		topo.Nodes[1].Key(): hy2Cfg,
	}, filepath.Join(tmpDir, "singbox.json"), "", "")
	if err != nil {
		t.Fatalf("BuildTopologyConfigIR: %v", err)
	}

	raw, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatalf("MarshalConfig: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	inbs := root["inbounds"].([]any)
	if len(inbs) != 2 {
		t.Fatalf("expected 2 inbounds (vless + hysteria2), got %d", len(inbs))
	}
	if inbs[0].(map[string]any)["type"] != "vless" || inbs[1].(map[string]any)["type"] != "hysteria2" {
		t.Fatalf("unexpected inbound types: %#v", inbs)
	}
	// Ensure no deprecated `type: "block"` outbound was emitted; FinalOutbound="block" uses `action: "reject"` rule!
	for _, ob := range root["outbounds"].([]any) {
		if ob.(map[string]any)["type"] == "block" {
			t.Fatalf("deprecated block outbound should not be emitted: %#v", ob)
		}
	}
	rules := root["route"].(map[string]any)["rules"].([]any)
	lastRule := rules[len(rules)-1].(map[string]any)
	if lastRule["action"] != "reject" {
		t.Fatalf("expected final reject rule for FinalOutbound=block, got %#v", lastRule)
	}
}

func TestSingboxCheckFailurePreservesLiveConfigFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	original := `{"inbounds":[{"type":"vless","tag":"vless-in","listen":"::","listen_port":443,"users":[]}],"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeSingboxRunner{checkErr: fmt.Errorf("invalid config syntax")}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{ConfigPath: cfgPath}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}

	err = userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}})
	if err == nil {
		t.Fatal("expected ApplyEngine to fail when sing-box check fails")
	}
	if runner.reloadCalls != 0 {
		t.Fatalf("reload must not run when check fails, got %d", runner.reloadCalls)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(after) != original {
		t.Fatalf("live config file was modified despite check failure!")
	}
}

func TestSingboxMarshalAndSyncAnyTLSWithPaddingScheme(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "anytls.json")
	cfg := panelapi.NodeConfig{
		Protocol:      "anytls",
		ListenIP:      "0.0.0.0",
		ServerPort:    8443,
		ServerName:    "anytls.example.com",
		PaddingScheme: "stop=8\n0=30-30\n1=100-400",
	}
	ir, err := core.BuildSingleNodeIR(cfg, core.XboardGenerateOptions{Out: outPath})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR anytls: %v", err)
	}
	raw, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatalf("MarshalConfig anytls: %v", err)
	}
	if err := os.WriteFile(outPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	inb0 := root["inbounds"].([]any)[0].(map[string]any)
	if inb0["type"] != "anytls" || inb0["tag"] != "anytls-in" {
		t.Fatalf("unexpected anytls inbound: %#v", inb0)
	}
	ps := inb0["padding_scheme"].([]any)
	if len(ps) != 3 || ps[0] != "stop=8" {
		t.Fatalf("unexpected padding_scheme in sing-box json: %#v", ps)
	}

	// Verify Attach + per-user auth_user passthrough works end-to-end on AnyTLS.
	runner := &fakeSingboxRunner{}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath: outPath,
		BinaryPath: "sing-box",
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            10809,
			Username:        "sh_u",
			Password:        "sh_secret",
			UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start anytls: %v", err)
	}
	defer engine.Close()

	u := panelapi.User{ID: 401, UUID: "anytls-uuid-401", SpeedLimit: 100}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u}); err != nil {
		t.Fatalf("ApplyEngine anytls: %v", err)
	}
	diskBytes, _ := os.ReadFile(outPath)
	var disk map[string]any
	_ = json.Unmarshal(diskBytes, &disk)
	u0 := disk["inbounds"].([]any)[0].(map[string]any)["users"].([]any)[0].(map[string]any)
	if u0["name"] != "anytls-uuid-401" || u0["password"] != "anytls-uuid-401" {
		t.Fatalf("unexpected anytls user entry: %#v", u0)
	}
	rules := disk["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["auth_user"].([]any)[0] != "anytls-uuid-401" {
		t.Fatalf("expected auth_user route rule for anytls user, got %#v", rules)
	}
}
