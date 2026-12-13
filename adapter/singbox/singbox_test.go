package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type fakeSingboxRunner struct {
	checkErr       error
	reloadErr      error
	checkCalls     int
	reloadCalls    int
	lastChecked    map[string]any
	lastReloadPath string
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

func (f *fakeSingboxRunner) ReloadExternal(_ context.Context, _ string, configPath string) error {
	f.reloadCalls++
	f.lastReloadPath = configPath
	return f.reloadErr
}

func testPassthroughEgress() *core.EgressEndpoint {
	return &core.EgressEndpoint{
		Host:            "127.0.0.1",
		Port:            10809,
		Username:        "sh_static",
		Password:        "sh_secret",
		UserPassthrough: true,
	}
}

func TestSingboxRequiresVerifiedPerUUIDPassthroughByDefault(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"inbounds":[{"type":"vless","tag":"vless-in","listen":"::","listen_port":443,"users":[]}],"outbounds":[{"type":"direct","tag":"direct"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// H-06 / M-05: Starting sing-box without UserPassthrough MUST fail explicitly
	// instead of silently producing empty Clash API per-user stats!
	eng, err := NewEngineWithRunner(core.AttachOptions{ConfigPath: cfgPath}, core.NewTrafficHook(core.NewUserManager(0)), &fakeSingboxRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err == nil || !strings.Contains(err.Error(), "-egress-user-passthrough") {
		t.Fatalf("H-06: expected Start() without UserPassthrough to fail explicitly, got %v", err)
	}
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
					"server_name": "board.example.com",
					"reality": {
						"enabled": true,
						"handshake": {"server": "board.example.com", "server_port": 443},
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
		ConfigPath:  cfgPath,
		BinaryPath:  "sing-box",
		EgressProxy: testPassthroughEgress(),
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	// 1. Initial sync -> validates via `sing-box check`, atomically writes config, reloads exact configPath.
	u1UUID := "b831381d-6324-4d53-ad4f-8cda48b30811"
	u1 := panelapi.User{ID: 301, UUID: u1UUID, SpeedLimit: 50}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}
	if runner.checkCalls != 1 || runner.reloadCalls != 1 || runner.lastReloadPath != cfgPath {
		t.Fatalf("check=%d reload=%d path=%q, want 1/1/%q", runner.checkCalls, runner.reloadCalls, runner.lastReloadPath, cfgPath)
	}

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

func TestSingboxEgressPreservesSecurityRejectRulePrecedenceAndCleanDetach(t *testing.T) {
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
				{"ip_is_private": true, "action": "reject"},
				{"ip_cidr": ["10.0.0.0/8", "192.168.0.0/16"], "action": "reject"},
				{"inbound": ["vless-in"], "auth_user": ["stale"], "outbound": "mini-agent-shell-u-stale"},
				{"action": "reject"}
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
		ConfigPath:  cfgPath,
		BinaryPath:  "sing-box",
		EgressProxy: testPassthroughEgress(),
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

	// H-02 CRITICAL SECURITY ASSERTION:
	// Order MUST be:
	//   [0] action=sniff
	//   [1] ip_is_private -> reject   (MUST precede egress!)
	//   [2] ip_cidr private -> reject (MUST precede egress!)
	//   [3] auth_user vless-in|uuid-1 -> mini-agent-shell-u-...
	//   [4] auth_user hy2-in|uuid-1   -> mini-agent-shell-u-...
	//   [5] catch-all final reject    (MUST follow egress!)
	rules := cfg["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 6 {
		t.Fatalf("expected 6 route rules, got %d: %#v", len(rules), rules)
	}
	if rules[0].(map[string]any)["action"] != "sniff" {
		t.Fatalf("rule[0] should stay sniff, got %#v", rules[0])
	}
	if rules[1].(map[string]any)["ip_is_private"] != true || rules[1].(map[string]any)["action"] != "reject" {
		t.Fatalf("H-02 VIOLATION: rule[1] must keep ip_is_private reject ahead of egress, got %#v", rules[1])
	}
	if rules[2].(map[string]any)["action"] != "reject" || rules[2].(map[string]any)["ip_cidr"] == nil {
		t.Fatalf("H-02 VIOLATION: rule[2] must keep ip_cidr reject ahead of egress, got %#v", rules[2])
	}
	if rules[3].(map[string]any)["auth_user"].([]any)[0] != "vless-in|uuid-1" {
		t.Fatalf("unexpected rule[3]: %#v", rules[3])
	}
	if rules[4].(map[string]any)["auth_user"].([]any)[0] != "hy2-in|uuid-1" {
		t.Fatalf("unexpected rule[4]: %#v", rules[4])
	}
	if !isCatchAllRule(rules[5].(map[string]any)) || rules[5].(map[string]any)["action"] != "reject" {
		t.Fatalf("rule[5] must keep catch-all final reject after egress, got %#v", rules[5])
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
	if len(cleanCfg["route"].(map[string]any)["rules"].([]any)) != 4 {
		t.Fatalf("expected original 4 non-shell rules after Close detach, got %#v", cleanCfg["route"].(map[string]any)["rules"])
	}
}

func TestSingboxCheckAndReloadFailuresPreserveOrRollbackLiveConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	original := `{"inbounds":[{"type":"vless","tag":"vless-in","listen":"::","listen_port":443,"users":[]}],"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Validation failure: live config never touched, reload never called.
	runner := &fakeSingboxRunner{checkErr: fmt.Errorf("invalid config syntax")}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{ConfigPath: cfgPath, EgressProxy: testPassthroughEgress()}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}

	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err == nil {
		t.Fatal("expected ApplyEngine to fail when sing-box check fails")
	}
	if runner.reloadCalls != 0 {
		t.Fatalf("reload must not run when check fails, got %d", runner.reloadCalls)
	}
	afterCheckFail, _ := os.ReadFile(cfgPath)
	if string(afterCheckFail) != original {
		t.Fatal("live config file was modified despite check failure")
	}

	// 2. M-01 Reload failure: check passes, rename happens, reload fails -> MUST rollback to original bytes!
	runner.checkErr = nil
	runner.reloadErr = fmt.Errorf("systemctl reload sing-box exited 1")
	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err == nil || !strings.Contains(err.Error(), "previous config restored") {
		t.Fatalf("M-01: expected rollback error on reload failure, got %v", err)
	}
	afterReloadFail, _ := os.ReadFile(cfgPath)
	if string(afterReloadFail) != original {
		t.Fatalf("M-01 VIOLATION: live config on disk was NOT rolled back after reload failure!\ngot:  %s\nwant: %s", afterReloadFail, original)
	}
}

func TestSingboxMarshalConfigIRDualVLESSAndHY2AndTopology(t *testing.T) {
	tmpDir := t.TempDir()
	vlessCfg := panelapi.NodeConfig{
		Protocol:   "vless",
		ListenIP:   "0.0.0.0",
		ServerPort: 443,
		TLSSettings: panelapi.TLSSettings{
			ServerName: "board.example.com",
			Dest:       "board.example.com",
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

	runner := &fakeSingboxRunner{}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath:  outPath,
		BinaryPath:  "sing-box",
		EgressProxy: testPassthroughEgress(),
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

func TestSingboxRefusesBypassingForwardRuleBeforeReject(t *testing.T) {
	dir := t.TempDir()

	// R-01 case 1: Custom outbound forwarding rule before private-IP reject rule
	// would let matching traffic (example.org) bypass per-UUID SOCKS5 accounting!
	bypassCases := []struct {
		name  string
		rules string
	}{
		{
			name:  "domain_suffix_warp_before_reject",
			rules: `[{"domain_suffix":["example.org"],"outbound":"warp"},{"ip_is_private":true,"action":"reject"}]`,
		},
		{
			name:  "action_route_before_reject",
			rules: `[{"action":"sniff"},{"domain_suffix":["example.org"],"action":"route","outbound":"warp"},{"ip_is_private":true,"action":"reject"}]`,
		},
		{
			name:  "inverted_unmanaged_inbound_before_reject",
			rules: `[{"inbound":["other-in"],"invert":true,"outbound":"warp"},{"ip_is_private":true,"action":"reject"}]`,
		},
		{
			name:  "logical_forward_before_reject",
			rules: `[{"type":"logical","mode":"and","rules":[{"domain_suffix":["example.org"]}],"outbound":"warp"},{"ip_is_private":true,"action":"reject"}]`,
		},
	}

	for _, tc := range bypassCases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(dir, tc.name+".json")
			cfgJSON := fmt.Sprintf(`{
				"inbounds": [
					{"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443, "users": []},
					{"type": "vless", "tag": "other-in", "listen": "::", "listen_port": 8443, "users": []}
				],
				"outbounds": [
					{"type": "direct", "tag": "direct"},
					{"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 40000}
				],
				"route": {"rules": %s, "final": "direct"}
			}`, tc.rules)
			if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			eng, err := NewEngineWithRunner(core.AttachOptions{
				ConfigPath:  cfgPath,
				InboundTag:  "vless-in",
				EgressProxy: testPassthroughEgress(),
			}, core.NewTrafficHook(core.NewUserManager(0)), &fakeSingboxRunner{})
			if err != nil {
				t.Fatal(err)
			}
			if err := eng.Start(); err == nil || !strings.Contains(err.Error(), "bypass per-UUID egress traffic accounting") {
				t.Fatalf("R-01 VIOLATION (%s): expected Start() to reject bypassing rule before reject, got %v", tc.name, err)
			}
		})
	}

	// R-01 safe case 1: Forwarding rule scoped STRICTLY to an unmanaged inbound
	// (`other-in`) before reject is allowed when attaching only to `vless-in`.
	unmanagedCfgPath := filepath.Join(dir, "safe_unmanaged.json")
	unmanagedJSON := `{
		"inbounds": [
			{"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443, "users": []},
			{"type": "vless", "tag": "other-in", "listen": "::", "listen_port": 8443, "users": []}
		],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 40000}
		],
		"route": {
			"rules": [
				{"inbound": ["other-in"], "outbound": "warp"},
				{"ip_is_private": true, "action": "reject"}
			],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(unmanagedCfgPath, []byte(unmanagedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	engSafe1, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath:  unmanagedCfgPath,
		InboundTag:  "vless-in",
		EgressProxy: testPassthroughEgress(),
	}, core.NewTrafficHook(core.NewUserManager(0)), &fakeSingboxRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if err := engSafe1.Start(); err != nil {
		t.Fatalf("expected unmanaged-inbound rule before reject to be allowed, got: %v", err)
	}

	// R-01 safe case 2: Forwarding rule placed AFTER reject is safe because
	// injected egress rules are inserted between reject and warp.
	orderedCfgPath := filepath.Join(dir, "safe_ordered.json")
	orderedJSON := `{
		"inbounds": [{"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443, "users": []}],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "socks", "tag": "warp", "server": "127.0.0.1", "server_port": 40000}
		],
		"route": {
			"rules": [
				{"action": "sniff"},
				{"ip_is_private": true, "action": "reject"},
				{"domain_suffix": ["example.org"], "outbound": "warp"}
			],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(orderedCfgPath, []byte(orderedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	userMgr := core.NewUserManager(0)
	engSafe2, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath:  orderedCfgPath,
		EgressProxy: testPassthroughEgress(),
	}, core.NewTrafficHook(userMgr), &fakeSingboxRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if err := engSafe2.Start(); err != nil {
		t.Fatalf("expected reject-before-warp config to succeed, got: %v", err)
	}
	if err := userMgr.ApplyEngine(engSafe2, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("ApplyEngine: %v", err)
	}
	diskBytes, _ := os.ReadFile(orderedCfgPath)
	var disk map[string]any
	_ = json.Unmarshal(diskBytes, &disk)
	rules := disk["route"].(map[string]any)["rules"].([]any)
	// Order MUST be: [0]=sniff, [1]=ip_is_private reject, [2]=egress auth_user, [3]=warp
	if len(rules) != 4 || rules[1].(map[string]any)["action"] != "reject" || rules[2].(map[string]any)["auth_user"] == nil || rules[3].(map[string]any)["outbound"] != "warp" {
		t.Fatalf("unexpected rule ordering for reject-before-warp: %#v", rules)
	}
}

func TestSingboxCmdlineMatchesOnlyTargetConfigInstance(t *testing.T) {
	dir := t.TempDir()
	cfgA := filepath.Join(dir, "node-a.json")
	cfgB := filepath.Join(dir, "node-b.json")
	if err := os.WriteFile(cfgA, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	// M-01: Must match ONLY the exact sing-box instance running cfgA.
	if !cmdlineMatchesConfigPath([]string{"/usr/bin/sing-box", "run", "-c", cfgA}, "sing-box", cfgA) {
		t.Fatal("expected -c cfgA to match")
	}
	if !cmdlineMatchesConfigPath([]string{"/usr/bin/sing-box", "run", "--config=" + cfgA}, "sing-box", cfgA) {
		t.Fatal("expected --config=cfgA to match")
	}
	if !cmdlineMatchesConfigPath([]string{"/usr/bin/sing-box", "run", "-C", dir}, "sing-box", cfgA) {
		t.Fatal("expected -C <parent dir> to match")
	}
	if cmdlineMatchesConfigPath([]string{"/usr/bin/sing-box", "run", "-c", cfgB}, "sing-box", cfgA) {
		t.Fatal("M-01 VIOLATION: cfgB must NOT match cfgA")
	}
	if cmdlineMatchesConfigPath([]string{"/usr/bin/other-daemon", "run", "-c", cfgA}, "sing-box", cfgA) {
		t.Fatal("M-01 VIOLATION: non-sing-box binary must NOT match")
	}
	if cmdlineMatchesConfigPath([]string{"/usr/bin/sing-box", "run", "-D", cfgA}, "sing-box", cfgA) {
		t.Fatal("M-01 VIOLATION: non-config flag -D must NOT match")
	}
}

func TestSingboxPreservesConfigFilePermissionsAcrossUpdateAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits are not enforced identically on Windows")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	original := `{"inbounds":[{"type":"vless","tag":"vless-in","listen":"::","listen_port":443,"users":[]}],"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := os.WriteFile(cfgPath, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o640); err != nil {
		t.Fatal(err)
	}

	runner := &fakeSingboxRunner{}
	userMgr := core.NewUserManager(0)
	eng, err := NewEngineWithRunner(core.AttachOptions{ConfigPath: cfgPath, EgressProxy: testPassthroughEgress()}, core.NewTrafficHook(userMgr), runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	if err := userMgr.ApplyEngine(eng, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("M-02 VIOLATION: expected 0640 after config update, got %04o", fi.Mode().Perm())
	}

	runner.reloadErr = fmt.Errorf("simulated reload error")
	if err := userMgr.ApplyEngine(eng, []panelapi.User{{ID: 1, UUID: "uuid-1"}, {ID: 2, UUID: "uuid-2"}}); err == nil {
		t.Fatal("expected reload error")
	}
	fiAfterRb, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if fiAfterRb.Mode().Perm() != 0o640 {
		t.Fatalf("M-02 VIOLATION: expected 0640 after rollback, got %04o", fiAfterRb.Mode().Perm())
	}
}

func TestSingboxVLESSFlowRespectsTransportAndPanelOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw := `{
		"inbounds": [
			{
				"type": "vless",
				"tag": "vless-ws-reality",
				"listen": "::",
				"listen_port": 443,
				"users": [],
				"transport": {"type": "ws", "path": "/ws"},
				"tls": {"enabled": true, "reality": {"enabled": true}}
			},
			{
				"type": "vless",
				"tag": "vless-override",
				"listen": "::",
				"listen_port": 8443,
				"users": [],
				"tls": {"enabled": true, "reality": {"enabled": true}}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"rules": [], "final": "direct"}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeSingboxRunner{}
	userMgr := core.NewUserManager(0)
	eng, err := NewEngineWithRunner(core.AttachOptions{
		ConfigPath:  cfgPath,
		EgressProxy: testPassthroughEgress(),
		InboundFlows: map[string]core.FlowOverride{
			"vless-override": {Flow: "", Set: true},
		},
	}, core.NewTrafficHook(userMgr), runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	u := panelapi.User{ID: 1, UUID: "11111111-2222-3333-4444-555555555555"}
	if err := userMgr.ApplyEngineByInbound(eng, map[string][]panelapi.User{
		"vless-ws-reality": {u},
		"vless-override":   {u},
	}); err != nil {
		t.Fatalf("ApplyEngineByInbound: %v", err)
	}
	inbs := runner.lastChecked["inbounds"].([]any)
	for _, item := range inbs {
		inb := item.(map[string]any)
		u0 := inb["users"].([]any)[0].(map[string]any)
		if flow, ok := u0["flow"]; ok && flow != "" {
			t.Fatalf("inbound %v unexpectedly set flow=%v", inb["tag"], flow)
		}
	}
}

func TestNativeRelayRetainsCredentialsAcrossUserUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "generated.json")
	ir := core.BuildConfigIRFromInbounds([]core.InboundIR{{Tag: "entry", Protocol: "vless", Port: 443}})
	ir.LocalRelays = []core.LocalRelay{{Tag: "relay", Port: 1080, Username: "internal", Password: "sample", OutboundTag: "hop"}}
	ir.Outbounds = append(ir.Outbounds, core.OutboundIR{Tag: "hop", Protocol: "shadowsocks", Server: "198.51.100.10", Port: 8388, Method: "aes-128-gcm", Password: "sample"})
	data, err := MarshalConfigIR(ir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeSingboxRunner{}
	e, err := NewEngineWithRunner(core.AttachOptions{ConfigPath: path, EgressProxy: testPassthroughEgress(), LocalRelays: ir.LocalRelays}, nil, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if tags := e.InboundTags(); len(tags) != 1 || tags[0] != "entry" {
		t.Fatal(tags)
	}
	if err = e.ApplyUsersByInbound(map[string][]panelapi.User{"entry": {{ID: 1, UUID: "one"}}}, nil); err != nil {
		t.Fatal(err)
	}
	relay := runner.lastChecked["inbounds"].([]any)[1].(map[string]any)
	rules := runner.lastChecked["route"].(map[string]any)["rules"].([]any)
	if relay["listen"] != "127.0.0.1" || relay["users"].([]any)[0].(map[string]any)["username"] != "internal" || len(rules) != 2 || rules[1].(map[string]any)["outbound"] != "hop" {
		t.Fatal("internal relay modified during user sync")
	}
}
