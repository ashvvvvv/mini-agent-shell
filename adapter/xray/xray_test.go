package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type fakeXrayRunner struct {
	lsiJSON          string
	inboundUsersJSON map[string]string
	lsrulesJSON      string
	lsoJSON          string
	statsJSON        string

	calls       [][]string
	subcmds     []string
	aduPayloads []map[string]any
	adoPayloads []map[string]any
	adrPayloads []map[string]any
	rmuCalls    [][]string
	rmrCalls    [][]string
	rmoCalls    [][]string
}

func (f *fakeXrayRunner) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	cp := append([]string(nil), args...)
	f.calls = append(f.calls, cp)
	if len(args) < 2 || args[0] != "api" {
		return nil, nil, fmt.Errorf("unexpected command: %v", args)
	}
	sub := args[1]
	f.subcmds = append(f.subcmds, sub)

	switch sub {
	case "lsi":
		return []byte(f.lsiJSON), nil, nil
	case "inbounduser":
		tag := ""
		for _, a := range args[2:] {
			if strings.HasPrefix(a, "-tag=") {
				tag = strings.TrimPrefix(a, "-tag=")
			}
		}
		if f.inboundUsersJSON != nil {
			if out, ok := f.inboundUsersJSON[tag]; ok {
				return []byte(out), nil, nil
			}
		}
		return []byte(`{}`), nil, nil
	case "lsrules":
		if f.lsrulesJSON == "" {
			return []byte(`{}`), nil, nil
		}
		return []byte(f.lsrulesJSON), nil, nil
	case "lso":
		if f.lsoJSON == "" {
			return []byte(`{}`), nil, nil
		}
		return []byte(f.lsoJSON), nil, nil
	case "statsquery":
		if f.statsJSON == "" {
			return []byte(`{}`), nil, nil
		}
		return []byte(f.statsJSON), nil, nil
	case "adu":
		m, err := readLastArgJSON(args)
		if err != nil {
			return nil, nil, err
		}
		f.aduPayloads = append(f.aduPayloads, m)
		return []byte("Added user(s)"), nil, nil
	case "ado":
		m, err := readLastArgJSON(args)
		if err != nil {
			return nil, nil, err
		}
		f.adoPayloads = append(f.adoPayloads, m)
		return []byte(`{}`), nil, nil
	case "adrules":
		m, err := readLastArgJSON(args)
		if err != nil {
			return nil, nil, err
		}
		f.adrPayloads = append(f.adrPayloads, m)
		return []byte(`{}`), nil, nil
	case "rmu":
		f.rmuCalls = append(f.rmuCalls, append([]string(nil), args[2:]...))
		return []byte("Removed user(s)"), nil, nil
	case "rmrules":
		f.rmrCalls = append(f.rmrCalls, append([]string(nil), args[2:]...))
		return []byte(`{}`), nil, nil
	case "rmo":
		f.rmoCalls = append(f.rmoCalls, append([]string(nil), args[2:]...))
		return []byte(`{}`), nil, nil
	default:
		return nil, nil, fmt.Errorf("unexpected xray api subcommand: %s", sub)
	}
}

func readLastArgJSON(args []string) (map[string]any, error) {
	path := args[len(args)-1]
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func TestXrayAttachModeDiscoveryHotSyncAndStatsDelta(t *testing.T) {
	u1UUID := "b831381d-6324-4d53-ad4f-8cda48b30811"
	u2UUID := "11111111-2222-3333-4444-555555555555"

	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [
				{
					"tag": "api",
					"proxySettings": {"_TypedMessage_": "xray.proxy.dokodemo.Config"}
				},
				{
					"tag": "vless-in",
					"receiverSettings": {
						"portList": 443,
						"streamSettings": {
							"securityType": "xray.transport.internet.reality.Config"
						}
					},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.vless.inbound.Config",
						"decryption": "none"
					}
				}
			]
		}`,
		inboundUsersJSON: map[string]string{
			"vless-in": `{"users": [{"email": "stale-old-user"}, {"email": "` + u1UUID + `"}]}`,
		},
		// Historical stats present BEFORE attach (must be seeded, NOT billed).
		statsJSON: `{
			"stat": [
				{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 200000},
				{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": "500000"}
			]
		}`,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
	}, hook, runner)
	if err != nil {
		t.Fatalf("NewEngineWithRunner: %v", err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	if tags := engine.InboundTags(); len(tags) != 1 || tags[0] != "vless-in" {
		t.Fatalf("InboundTags() = %v, want [vless-in]", tags)
	}

	// 1. Initial reconciliation: must remove stale-old-user and add ONLY u2 (u1 already exists).
	u1 := panelapi.User{ID: 301, UUID: u1UUID, SpeedLimit: 50}
	u2 := panelapi.User{ID: 302, UUID: u2UUID, SpeedLimit: 100}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}
	if len(runner.rmuCalls) != 1 {
		t.Fatalf("expected 1 rmu call for stale user, got %v", runner.rmuCalls)
	}
	if got := strings.Join(runner.rmuCalls[0], " "); !strings.Contains(got, "-tag=vless-in") || !strings.Contains(got, "stale-old-user") {
		t.Fatalf("unexpected rmu call: %v", runner.rmuCalls[0])
	}
	if len(runner.aduPayloads) != 1 {
		t.Fatalf("expected 1 adu payload, got %d", len(runner.aduPayloads))
	}
	inbs := runner.aduPayloads[0]["inbounds"].([]any)
	inb0 := inbs[0].(map[string]any)
	settings := inb0["settings"].(map[string]any)
	if settings["decryption"] != "none" {
		t.Fatalf("adu decryption = %v, want none", settings["decryption"])
	}
	clients := settings["clients"].([]any)
	if len(clients) != 1 {
		t.Fatalf("expected only 1 new client (u2) in adu, got %#v", clients)
	}
	c0 := clients[0].(map[string]any)
	if c0["id"] != u2UUID || c0["email"] != u2UUID || c0["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected adu client entry: %#v", c0)
	}

	// 2. Speed-limit-only change must execute ZERO xray CLI commands!
	callsBefore := len(runner.calls)
	u1Faster := panelapi.User{ID: 301, UUID: u1UUID, SpeedLimit: 200}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Faster, u2}); err != nil {
		t.Fatalf("ApplyEngine speed limit only: %v", err)
	}
	if len(runner.calls) != callsBefore {
		t.Fatalf("expected 0 CLI calls on speed-limit-only update, got %v", runner.calls[callsBefore:])
	}

	// 3. Poll before new traffic -> pre-attach historical counters must NOT be billed.
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats baseline: %v", err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 delta for pre-attach historical stats, got %v", snap)
	}

	// 4. Simulate new traffic (+1500 up, +3000 down for u1).
	runner.statsJSON = `{
		"stat": [
			{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 201500},
			{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": 503000}
		]
	}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats delta: %v", err)
	}
	d1 := hook.SnapshotDelta()
	if got := d1["vless-in"]["301"]; got != [2]int64{1500, 3000} {
		t.Fatalf("d1[vless-in][301] = %v, want [1500 3000]", got)
	}
	hook.CommitSnapshot(d1)

	// 5. Simulate external xray restart (counters reset to smaller values: up=400, down=800).
	runner.statsJSON = `{
		"stat": [
			{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 400},
			{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": 800}
		]
	}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats restart: %v", err)
	}
	d2 := hook.SnapshotDelta()
	if got := d2["vless-in"]["301"]; got != [2]int64{400, 800} {
		t.Fatalf("d2[vless-in][301] after restart = %v, want [400 800]", got)
	}
}

func TestXraySharedEgressHotInjectAndCleanDetach(t *testing.T) {
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		lsrulesJSON: `{"rules": [{"tag": "mini-agent-shell-egress", "ruleTag": "mini-agent-shell-egress-rule"}, {"tag": "block", "ruleTag": "user-block-rule"}]}`,
		lsoJSON:     `{"outbounds": [{"tag": "direct"}, {"tag": "mini-agent-shell-egress"}]}`,
		statsJSON:   `{}`,
	}

	userMgr := core.NewUserManager(500)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
		EgressProxy: &core.EgressEndpoint{
			Host:     "127.0.0.1",
			Port:     10809,
			Username: "sh_user",
			Password: "sh_pass",
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify stale rule & outbound cleaned up (leaving user-block-rule untouched).
	if len(runner.rmrCalls) != 1 || !strings.Contains(strings.Join(runner.rmrCalls[0], " "), "mini-agent-shell-egress-rule") || strings.Contains(strings.Join(runner.rmrCalls[0], " "), "user-block-rule") {
		t.Fatalf("unexpected stale rmrules call: %v", runner.rmrCalls)
	}
	if len(runner.rmoCalls) != 1 || !strings.Contains(strings.Join(runner.rmoCalls[0], " "), "mini-agent-shell-egress") {
		t.Fatalf("unexpected stale rmo call: %v", runner.rmoCalls)
	}

	// Verify new shared outbound + rule injected.
	if len(runner.adoPayloads) != 1 || len(runner.adrPayloads) != 1 {
		t.Fatalf("expected 1 ado and 1 adrules payload, got ado=%d adrules=%d", len(runner.adoPayloads), len(runner.adrPayloads))
	}
	outs := runner.adoPayloads[0]["outbounds"].([]any)
	o0 := outs[0].(map[string]any)
	if o0["tag"] != sharedEgressOutTag || o0["protocol"] != "socks" {
		t.Fatalf("unexpected shared egress outbound: %#v", o0)
	}

	// Close must cleanly detach our injected rule & outbound.
	if err := engine.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(runner.rmrCalls) < 2 || len(runner.rmoCalls) < 2 {
		t.Fatalf("expected Close() to remove injected rules and outbounds, rmr=%d rmo=%d", len(runner.rmrCalls), len(runner.rmoCalls))
	}
}

func TestXrayNativePerUserPassthroughLifecycle(t *testing.T) {
	u1UUID := "aaaaaaaa-1111-2222-3333-444444444444"
	u2UUID := "bbbbbbbb-1111-2222-3333-444444444444"

	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON: map[string]string{
			"vless-in": `{"users": [{"email": "` + u1UUID + `"}]}`,
		},
		lsrulesJSON: `{"rules": [{"tag": "mini-agent-shell-u-deadbeef", "ruleTag": "mini-agent-shell-r-deadbeef"}]}`,
		lsoJSON:     `{"outbounds": [{"tag": "mini-agent-shell-u-deadbeef"}]}`,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            10809,
			Username:        "sh_static",
			Password:        "sh_secret",
			UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Start must NOT call statsquery in UserPassthrough mode.
	for _, sub := range runner.subcmds {
		if sub == "statsquery" {
			t.Fatalf("Start() unexpectedly invoked statsquery in UserPassthrough mode")
		}
	}

	// Initial sync with [u1, u2]: BOTH u1 and u2 must get per-user SOCKS5 outbounds & rules
	// (ordered ado -> adrules -> adu), while only u2 is added via adu.
	subBefore := len(runner.subcmds)
	u1 := panelapi.User{ID: 1, UUID: u1UUID, SpeedLimit: 50}
	u2 := panelapi.User{ID: 2, UUID: u2UUID, SpeedLimit: 100}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("ApplyEngine: %v", err)
	}
	gotOrder := strings.Join(runner.subcmds[subBefore:], ",")
	if gotOrder != "ado,adrules,adu" {
		t.Fatalf("add command order = %q, want %q", gotOrder, "ado,adrules,adu")
	}
	outs := runner.adoPayloads[0]["outbounds"].([]any)
	if len(outs) != 2 {
		t.Fatalf("expected 2 per-user outbounds, got %d", len(outs))
	}
	s0 := outs[0].(map[string]any)["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	u0 := s0["users"].([]any)[0].(map[string]any)
	if u0["user"] != u1UUID || u0["pass"] != "sh_secret" {
		t.Fatalf("unexpected per-user socks5 creds: %#v", u0)
	}

	// PollStats must be a no-op (0 CLI calls) to prevent double-counting.
	callsBeforePoll := len(runner.calls)
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats: %v", err)
	}
	if len(runner.calls) != callsBeforePoll {
		t.Fatalf("PollStats unexpectedly invoked CLI in UserPassthrough mode")
	}

	// Removing u1 must execute rmu -> rmrules -> rmo in exact order!
	subBeforeDel := len(runner.subcmds)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u2}); err != nil {
		t.Fatalf("ApplyEngine remove u1: %v", err)
	}
	delOrder := strings.Join(runner.subcmds[subBeforeDel:], ",")
	if delOrder != "rmu,rmrules,rmo" {
		t.Fatalf("remove command order = %q, want %q", delOrder, "rmu,rmrules,rmo")
	}

	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestXrayMultiInboundTopologyStatsAndNamespacing(t *testing.T) {
	uUUID := "cccccccc-1111-2222-3333-444444444444"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [
				{
					"tag": "vless-node-1",
					"receiverSettings": {"portList": 10001},
					"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
				},
				{
					"tag": "vless-node-2",
					"receiverSettings": {"portList": 10002},
					"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
				}
			]
		}`,
		statsJSON: `{}`,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}

	u := panelapi.User{ID: 301, UUID: uUUID}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{
		"vless-node-1": {u},
		"vless-node-2": {u},
	}); err != nil {
		t.Fatal(err)
	}

	// Verify emails were namespaced with "<tag>|<uuid>" across the 2 inbounds.
	if len(runner.aduPayloads) != 2 {
		t.Fatalf("expected 2 adu payloads, got %d", len(runner.aduPayloads))
	}
	c1 := runner.aduPayloads[0]["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)
	c2 := runner.aduPayloads[1]["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)
	if c1["email"] != "vless-node-1|"+uUUID || c2["email"] != "vless-node-2|"+uUUID {
		t.Fatalf("unexpected namespaced emails: c1=%v c2=%v", c1["email"], c2["email"])
	}

	// Verify PollStats attributes traffic independently to vless-node-1 vs vless-node-2.
	runner.statsJSON = `{
		"stat": [
			{"name": "user>>>vless-node-1|` + uUUID + `>>>traffic>>>uplink", "value": 1000},
			{"name": "user>>>vless-node-1|` + uUUID + `>>>traffic>>>downlink", "value": 2000},
			{"name": "user>>>vless-node-2|` + uUUID + `>>>traffic>>>uplink", "value": 5000},
			{"name": "user>>>vless-node-2|` + uUUID + `>>>traffic>>>downlink", "value": 9000}
		]
	}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	delta := hook.SnapshotDelta()
	if got := delta["vless-node-1"]["301"]; got != [2]int64{1000, 2000} {
		t.Fatalf("delta[vless-node-1][301] = %v, want [1000 2000]", got)
	}
	if got := delta["vless-node-2"]["301"]; got != [2]int64{5000, 9000} {
		t.Fatalf("delta[vless-node-2][301] = %v, want [5000 9000]", got)
	}
}

func TestMarshalXrayConfigIRSingleAndTopology(t *testing.T) {
	// 1. Single-node VLESS + REALITY + ML-KEM-768 + mldsa65Seed.
	cfg := panelapi.NodeConfig{
		Protocol:   "vless",
		ListenIP:   "0.0.0.0",
		ServerPort: 443,
		Encryption: "mlkem768x25519plus",
		EncryptionSettings: panelapi.EncryptionSettings{
			Mode:       "native",
			Ticket:     "600s",
			PrivateKey: "test-mlkem-private-key",
		},
		TLSSettings: panelapi.TLSSettings{
			ServerName:  "www.microsoft.com",
			Dest:        "www.microsoft.com",
			ServerPort:  panelapi.StringInt("443"),
			PrivateKey:  "test-reality-priv",
			ShortID:     "abcd1234",
			Mldsa65Seed: "test-mldsa65-seed",
		},
	}
	ir, err := core.BuildSingleNodeIR(cfg, core.XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "xray.json")})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR: %v", err)
	}
	raw, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatalf("MarshalConfig: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("unmarshal generated xray config: %v", err)
	}
	apiObj := root["api"].(map[string]any)
	if apiObj["listen"] != defaultAPIAddr {
		t.Fatalf("api.listen = %v, want %s", apiObj["listen"], defaultAPIAddr)
	}
	inb0 := root["inbounds"].([]any)[0].(map[string]any)
	settings := inb0["settings"].(map[string]any)
	if !strings.HasPrefix(settings["decryption"].(string), "mlkem768x25519plus.native.600s.") {
		t.Fatalf("unexpected decryption: %v", settings["decryption"])
	}
	rs := inb0["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if rs["mldsa65Seed"] != "test-mldsa65-seed" || rs["privateKey"] != "test-reality-priv" {
		t.Fatalf("unexpected realitySettings: %#v", rs)
	}
	outs := root["outbounds"].([]any)
	if outs[0].(map[string]any)["tag"] != "direct" {
		t.Fatalf("expected direct to be first outbound in single-node config, got %#v", outs[0])
	}

	// Verify parseConfigFileMeta reads back api.listen & inbound metadata cleanly.
	meta, err := parseConfigFileMeta(raw)
	if err != nil {
		t.Fatalf("parseConfigFileMeta: %v", err)
	}
	if meta.APIAddr != defaultAPIAddr || meta.Inbounds["vless-in"].Protocol != "vless" || meta.Inbounds["vless-in"].Port != 443 {
		t.Fatalf("unexpected parsed config meta: %#v", meta)
	}

	// 2. Topology with Shadowsocks outbound and FinalOutbound="block".
	topoIR := core.ConfigIR{
		LogLevel: "warning",
		Inbounds: ir.Inbounds,
		Outbounds: []core.OutboundIR{
			{Tag: "direct", Protocol: "direct"},
			{Tag: "block", Protocol: "block"},
			{Tag: "ss-hop", Protocol: "shadowsocks", Server: "1.2.3.4", Port: 8388, Method: "2022-blake3-aes-128-gcm", Password: "secret"},
		},
		Routes: []core.RouteRuleIR{
			{InboundTag: "vless-in", OutboundTag: "ss-hop"},
		},
		FinalOutbound: "block",
	}
	topoRaw, err := NewDriver().MarshalConfig(topoIR)
	if err != nil {
		t.Fatalf("MarshalConfig topology: %v", err)
	}
	var topoRoot map[string]any
	if err := json.Unmarshal(topoRaw, &topoRoot); err != nil {
		t.Fatal(err)
	}
	topoOuts := topoRoot["outbounds"].([]any)
	if topoOuts[0].(map[string]any)["tag"] != "block" {
		t.Fatalf("expected FinalOutbound=block to be promoted to outbounds[0], got %#v", topoOuts[0])
	}
}

func TestXrayRealityVLESSEncryptionUsersFlowAndNetwork(t *testing.T) {
	uUUID := "dddddddd-1111-2222-3333-444444444444"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [
				{
					"tag": "sni-demux-443",
					"receiverSettings": {"portList": 443},
					"proxySettings": {"_TypedMessage_": "xray.proxy.dokodemo.Config"}
				},
				{
					"tag": "vless-reality-enc-in",
					"receiverSettings": {
						"portList": 10441,
						"streamSettings": {
							"protocolName": "tcp",
							"securityType": "xray.transport.internet.reality.Config"
						}
					},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.vless.inbound.Config",
						"decryption": "test-vless-decryption-key-placeholder"
					}
				},
				{
					"tag": "vless-xhttp-in",
					"receiverSettings": {
						"portList": 10442,
						"streamSettings": {
							"protocolName": "splithttp",
							"securityType": "xray.transport.internet.reality.Config"
						}
					},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.vless.inbound.Config",
						"decryption": "none"
					}
				},
				{
					"tag": "vless-users-proto-in",
					"receiverSettings": {
						"portList": 10443,
						"streamSettings": {
							"protocolName": "tcp"
						}
					},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.vless.inbound.Config",
						"decryption": "test-vless-decryption-key-placeholder",
						"users": [
							{
								"email": "seed@local",
								"account": {
									"_TypedMessage_": "xray.proxy.vless.Account",
									"flow": "xtls-rprx-vision-udp443",
									"id": "00000000-0000-0000-0000-000000000000"
								}
							}
						]
					}
				}
			]
		}`,
		statsJSON: `{}`,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	u := panelapi.User{ID: 1, UUID: uUUID}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{
		"vless-reality-enc-in":         {u},
		"vless-xhttp-in":       {u},
		"vless-users-proto-in": {u},
	}); err != nil {
		t.Fatalf("ApplyEngineByInbound: %v", err)
	}

	gotFlow := map[string]string{}
	for _, p := range runner.aduPayloads {
		inb := p["inbounds"].([]any)[0].(map[string]any)
		tag := inb["tag"].(string)
		c0 := inb["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)
		if f, ok := c0["flow"].(string); ok {
			gotFlow[tag] = f
		} else {
			gotFlow[tag] = ""
		}
	}
	if gotFlow["vless-reality-enc-in"] != "xtls-rprx-vision" {
		t.Fatalf("vless-reality-enc-in (REALITY + VLESS Encryption + tcp) flow = %q, want xtls-rprx-vision", gotFlow["vless-reality-enc-in"])
	}
	if gotFlow["vless-xhttp-in"] != "" {
		t.Fatalf("vless-xhttp-in (REALITY + splithttp) flow = %q, want empty", gotFlow["vless-xhttp-in"])
	}
	if gotFlow["vless-users-proto-in"] != "xtls-rprx-vision-udp443" {
		t.Fatalf("vless-users-proto-in (protobuf users[].account.flow) flow = %q, want xtls-rprx-vision-udp443", gotFlow["vless-users-proto-in"])
	}
}

func TestXrayPanelFlowOverrideAndSelfHealLiveUsers(t *testing.T) {
	uUUID := "eeeeeeee-1111-2222-3333-444444444444"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [
				{
					"tag": "vless-plain-enc-in",
					"receiverSettings": {
						"portList": 10441,
						"streamSettings": {"protocolName": "tcp"}
					},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.vless.inbound.Config",
						"decryption": "test-vless-decryption-key-placeholder"
					}
				},
				{
					"tag": "vless-explicit-empty-in",
					"receiverSettings": {
						"portList": 10442,
						"streamSettings": {
							"protocolName": "tcp",
							"securityType": "xray.transport.internet.reality.Config"
						}
					},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.vless.inbound.Config",
						"decryption": "none"
					}
				}
			]
		}`,
		// Simulate previously mis-synced user with flow="" on vless-plain-enc-in.
		inboundUsersJSON: map[string]string{
			"vless-plain-enc-in": `{
				"users": [{
					"email": "vless-plain-enc-in|` + uUUID + `",
					"account": {"_TypedMessage_": "xray.proxy.vless.Account", "id": "` + uUUID + `"}
				}]
			}`,
			"vless-explicit-empty-in": `{}`,
		},
		statsJSON: `{}`,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
		InboundFlows: map[string]core.FlowOverride{
			"vless-plain-enc-in":      {Flow: "xtls-rprx-vision", Set: true},
			"vless-explicit-empty-in": {Flow: "", Set: true},
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	u := panelapi.User{ID: 7, UUID: uUUID}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{
		"vless-plain-enc-in":      {u},
		"vless-explicit-empty-in": {u},
	}); err != nil {
		t.Fatalf("ApplyEngineByInbound: %v", err)
	}

	// Mismatched existing user on vless-plain-enc-in must be removed and re-added with xtls-rprx-vision.
	if len(runner.rmuCalls) != 1 || !strings.Contains(strings.Join(runner.rmuCalls[0], " "), "vless-plain-enc-in|"+uUUID) {
		t.Fatalf("expected rmu to self-heal mismatched flow user, got %v", runner.rmuCalls)
	}
	gotFlow := map[string]string{}
	for _, p := range runner.aduPayloads {
		inb := p["inbounds"].([]any)[0].(map[string]any)
		tag := inb["tag"].(string)
		c0 := inb["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)
		if f, ok := c0["flow"].(string); ok {
			gotFlow[tag] = f
		} else {
			gotFlow[tag] = ""
		}
	}
	if gotFlow["vless-plain-enc-in"] != "xtls-rprx-vision" {
		t.Fatalf("vless-plain-enc-in flow = %q, want xtls-rprx-vision", gotFlow["vless-plain-enc-in"])
	}
	if gotFlow["vless-explicit-empty-in"] != "" {
		t.Fatalf("vless-explicit-empty-in flow = %q, want empty (explicit panel override)", gotFlow["vless-explicit-empty-in"])
	}
}

func TestParseConfigFileMetaDokodemoDemuxAndVLESSEnc(t *testing.T) {
	raw := []byte(`{
		"api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
		"inbounds": [
			{
				"tag": "sni-demux-443",
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "dokodemo-door"
			},
			{
				"tag": "api",
				"listen": "127.0.0.1",
				"port": 10085,
				"protocol": "dokodemo-door"
			},
			{
				"tag": "vless-reality-enc-in",
				"listen": "127.0.0.1",
				"port": 10441,
				"protocol": "vless",
				"settings": {
					"clients": [],
					"decryption": "mlkem768x25519plus.native.600s.testkey"
				},
				"streamSettings": {
					"network": "tcp",
					"security": "reality"
				}
			}
		]
	}`)
	meta, err := parseConfigFileMeta(raw)
	if err != nil {
		t.Fatalf("parseConfigFileMeta: %v", err)
	}
	if meta.APIAddr != "127.0.0.1:10085" {
		t.Fatalf("APIAddr = %q, want 127.0.0.1:10085 (must not be hijacked by sni-demux-443)", meta.APIAddr)
	}
	inb, ok := meta.Inbounds["vless-reality-enc-in"]
	if !ok {
		t.Fatalf("missing vless-reality-enc-in in parsed meta: %+v", meta.Inbounds)
	}
	if inb.Flow != "xtls-rprx-vision" {
		t.Fatalf("vless-reality-enc-in Flow = %q, want xtls-rprx-vision", inb.Flow)
	}
}
