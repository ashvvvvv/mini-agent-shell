package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type fakeXrayRunner struct {
	lsiJSON             string
	lsiFailTimes        int
	inboundUsersJSON    map[string]string
	inboundUserCountErr error
	lsrulesJSON         string
	lsoJSON             string
	statsJSON           string

	liveByTag map[string]map[string]bool // auto-tracked live emails when nil -> initialized from inboundUsersJSON

	calls       [][]string
	subcmds     []string
	aduPayloads []map[string]any
	adoPayloads []map[string]any
	adrPayloads []map[string]any
	rmuCalls    [][]string
	rmrCalls    [][]string
	rmoCalls    [][]string
}

func (f *fakeXrayRunner) ensureLive(tag string) map[string]bool {
	if f.liveByTag == nil {
		f.liveByTag = make(map[string]map[string]bool)
	}
	if m, ok := f.liveByTag[tag]; ok {
		return m
	}
	m := make(map[string]bool)
	if f.inboundUsersJSON != nil {
		if raw, ok := f.inboundUsersJSON[tag]; ok {
			if parsed, err := parseInboundUsersJSON([]byte(raw)); err == nil {
				for em := range parsed {
					m[em] = true
				}
			}
		}
	}
	f.liveByTag[tag] = m
	return m
}

func (f *fakeXrayRunner) simulateXrayRestart() {
	f.liveByTag = make(map[string]map[string]bool)
	f.inboundUsersJSON = map[string]string{}
	f.lsrulesJSON = `{}`
	f.lsoJSON = `{}`
	f.statsJSON = `{}`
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
		if f.lsiFailTimes > 0 {
			f.lsiFailTimes--
			return nil, nil, fmt.Errorf("connection refused")
		}
		return []byte(f.lsiJSON), nil, nil
	case "inboundusercount":
		if f.inboundUserCountErr != nil {
			return nil, nil, f.inboundUserCountErr
		}
		tag := ""
		for _, a := range args[2:] {
			if strings.HasPrefix(a, "-tag=") {
				tag = strings.TrimPrefix(a, "-tag=")
			}
		}
		cnt := len(f.ensureLive(tag))
		if cnt == 0 {
			return []byte(`{}`), nil, nil
		}
		return []byte(fmt.Sprintf(`{"count": %d}`, cnt)), nil, nil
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
		if inbs, ok := m["inbounds"].([]any); ok {
			for _, rawInb := range inbs {
				inb, _ := rawInb.(map[string]any)
				tag, _ := inb["tag"].(string)
				live := f.ensureLive(tag)
				if settings, ok := inb["settings"].(map[string]any); ok {
					if clients, ok := settings["clients"].([]any); ok {
						for _, rawC := range clients {
							c, _ := rawC.(map[string]any)
							if em, _ := c["email"].(string); em != "" {
								live[em] = true
							}
						}
					}
				}
			}
		}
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
		tag := ""
		var emails []string
		for _, a := range args[2:] {
			if strings.HasPrefix(a, "-tag=") {
				tag = strings.TrimPrefix(a, "-tag=")
			} else if !strings.HasPrefix(a, "-") {
				emails = append(emails, a)
			}
		}
		if tag != "" {
			live := f.ensureLive(tag)
			for _, em := range emails {
				delete(live, em)
			}
		}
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

	// 2. Speed-limit-only change must execute ZERO mutation commands (only read-only inboundusercount probe)!
	subBeforeSpeed := len(runner.subcmds)
	u1Faster := panelapi.User{ID: 301, UUID: u1UUID, SpeedLimit: 200}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Faster, u2}); err != nil {
		t.Fatalf("ApplyEngine speed limit only: %v", err)
	}
	if got := strings.Join(runner.subcmds[subBeforeSpeed:], ","); got != "inboundusercount" {
		t.Fatalf("expected only read-only inboundusercount on speed-limit-only update, got %q", got)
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

	// Removing u1 must probe live count then execute rmu -> rmrules -> rmo in exact order!
	subBeforeDel := len(runner.subcmds)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u2}); err != nil {
		t.Fatalf("ApplyEngine remove u1: %v", err)
	}
	delOrder := strings.Join(runner.subcmds[subBeforeDel:], ",")
	if delOrder != "inboundusercount,rmu,rmrules,rmo" {
		t.Fatalf("remove command order = %q, want %q", delOrder, "inboundusercount,rmu,rmrules,rmo")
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

func TestParseInboundUserCountJSON(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    int
		wantErr bool
	}{
		{name: "empty", raw: "", want: 0},
		{name: "empty object", raw: "{}", want: 0},
		{name: "numeric count", raw: `{"count": 3}`, want: 3},
		{name: "string count", raw: `{"count": "12"}`, want: 12},
		{name: "with banner", raw: "Xray 26.11.9\n{\"count\": 1}\n", want: 1},
		{name: "negative", raw: `{"count": -1}`, wantErr: true},
		{name: "malformed", raw: `not json`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseInboundUserCountJSON([]byte(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %d", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestXraySelfHealAfterExternalRestart(t *testing.T) {
	u1UUID := "11111111-aaaa-bbbb-cccc-000000000001"
	u2UUID := "22222222-aaaa-bbbb-cccc-000000000002"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {
					"portList": 443,
					"streamSettings": {"protocolName": "tcp", "securityType": "xray.transport.internet.reality.Config"}
				},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON: map[string]string{"vless-in": `{}`},
		statsJSON:        `{}`,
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

	u1 := panelapi.User{ID: 101, UUID: u1UUID}
	u2 := panelapi.User{ID: 102, UUID: u2UUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	if len(runner.aduPayloads) != 1 {
		t.Fatalf("expected 1 initial adu payload, got %d", len(runner.aduPayloads))
	}

	// Simulate pre-restart traffic (1000 up, 2000 down for u1).
	runner.statsJSON = `{"stat": [
		{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 1000},
		{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": 2000}
	]}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats pre-restart: %v", err)
	}
	dPre := hook.SnapshotDelta()
	hook.CommitSnapshot(dPre)

	// Simulate external xray restart: in-memory users & stats wiped to 0.
	runner.simulateXrayRestart()

	// Next poll has IDENTICAL panel user list — must detect live=0 != expected=2 and re-add both users!
	aduBefore := len(runner.aduPayloads)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("ApplyEngine after restart: %v", err)
	}
	if len(runner.aduPayloads) != aduBefore+1 {
		t.Fatalf("expected self-heal adu payload after xray restart, got %d new payloads", len(runner.aduPayloads)-aduBefore)
	}
	clients := runner.aduPayloads[len(runner.aduPayloads)-1]["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any)
	if len(clients) != 2 {
		t.Fatalf("expected 2 re-added clients after restart, got %d", len(clients))
	}
	for _, raw := range clients {
		c := raw.(map[string]any)
		if c["flow"] != "xtls-rprx-vision" {
			t.Fatalf("re-added client flow = %v, want xtls-rprx-vision", c["flow"])
		}
	}

	// Post-restart traffic exceeds pre-restart counter (1500 > 1000): because
	// ResetOnRestart cleared wiped baselines, the full 1500/2500 must be billed
	// (no under-billing of 1000/2000!).
	runner.statsJSON = `{"stat": [
		{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 1500},
		{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": 2500}
	]}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats post-restart: %v", err)
	}
	dPost := hook.SnapshotDelta()
	if got := dPost["vless-in"]["101"]; got != [2]int64{1500, 2500} {
		t.Fatalf("post-restart delta = %v, want [1500 2500]", got)
	}
}

func TestXraySelfHealPerUserPassthroughAfterRestart(t *testing.T) {
	u1UUID := "aaaaaaaa-0000-0000-0000-000000000001"
	u2UUID := "bbbbbbbb-0000-0000-0000-000000000002"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON: map[string]string{"vless-in": `{}`},
		lsrulesJSON:      `{}`,
		lsoJSON:          `{}`,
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

	u1 := panelapi.User{ID: 1, UUID: u1UUID}
	u2 := panelapi.User{ID: 2, UUID: u2UUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// Simulate external xray restart (users, rules, and outbounds all wiped).
	runner.simulateXrayRestart()
	subBefore := len(runner.subcmds)
	adoBefore := len(runner.adoPayloads)
	adrBefore := len(runner.adrPayloads)
	aduBefore := len(runner.aduPayloads)

	// Next poll with unchanged panel users must re-inject ado -> adrules -> adu!
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("self-heal apply: %v", err)
	}
	if len(runner.adoPayloads) != adoBefore+1 || len(runner.adrPayloads) != adrBefore+1 || len(runner.aduPayloads) != aduBefore+1 {
		t.Fatalf("expected per-user ado+adrules+adu re-injection, got ado=%d adrules=%d adu=%d",
			len(runner.adoPayloads)-adoBefore, len(runner.adrPayloads)-adrBefore, len(runner.aduPayloads)-aduBefore)
	}
	// Verify ordering: ado -> adrules -> adu so users never bypass SOCKS5 hub.
	gotSeq := strings.Join(runner.subcmds[subBefore:], ",")
	if !strings.HasSuffix(gotSeq, "ado,adrules,adu") {
		t.Fatalf("self-heal command sequence = %q, expected suffix ado,adrules,adu", gotSeq)
	}
	outs := runner.adoPayloads[len(runner.adoPayloads)-1]["outbounds"].([]any)
	if len(outs) != 2 {
		t.Fatalf("expected 2 re-injected per-user outbounds, got %d", len(outs))
	}
}

func TestXraySelfHealSharedEgressAfterRestart(t *testing.T) {
	u1UUID := "cccccccc-0000-0000-0000-000000000001"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON: map[string]string{"vless-in": `{}`},
		lsrulesJSON:      `{}`,
		lsoJSON:          `{}`,
		statsJSON:        `{}`,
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

	u1 := panelapi.User{ID: 1, UUID: u1UUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// Simulate external xray restart (shared egress outbound + rule + inbound user wiped).
	runner.simulateXrayRestart()
	adoBefore := len(runner.adoPayloads)
	adrBefore := len(runner.adrPayloads)
	aduBefore := len(runner.aduPayloads)

	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("self-heal shared egress apply: %v", err)
	}
	if len(runner.adoPayloads) != adoBefore+1 || len(runner.adrPayloads) != adrBefore+1 || len(runner.aduPayloads) != aduBefore+1 {
		t.Fatalf("expected shared egress + user re-injection, got ado=%d adrules=%d adu=%d",
			len(runner.adoPayloads)-adoBefore, len(runner.adrPayloads)-adrBefore, len(runner.aduPayloads)-aduBefore)
	}
}

func TestXraySelfHealPartialDriftNoDuplicateAddAndNoDoubleBilling(t *testing.T) {
	u1UUID := "dddddddd-0000-0000-0000-000000000001"
	u2UUID := "eeeeeeee-0000-0000-0000-000000000002"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON: map[string]string{"vless-in": `{}`},
		statsJSON:        `{}`,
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

	u1 := panelapi.User{ID: 1, UUID: u1UUID}
	u2 := panelapi.User{ID: 2, UUID: u2UUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// u1 accumulates 500,000 bytes in live Xray (already billed & committed).
	runner.statsJSON = `{"stat": [
		{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 500000},
		{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": 500000}
	]}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats: %v", err)
	}
	hook.CommitSnapshot(hook.SnapshotDelta())

	// Simulate partial drift (NOT a full restart): u2 vanished while u1 is still live in Xray.
	delete(runner.liveByTag["vless-in"], u2UUID)
	runner.inboundUsersJSON["vless-in"] = `{"users": [{"email": "` + u1UUID + `"}]}`

	aduBefore := len(runner.aduPayloads)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("partial drift reconcile: %v", err)
	}
	if len(runner.aduPayloads) != aduBefore+1 {
		t.Fatalf("expected 1 adu payload for missing u2, got %d", len(runner.aduPayloads)-aduBefore)
	}
	clients := runner.aduPayloads[len(runner.aduPayloads)-1]["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any)
	if len(clients) != 1 || clients[0].(map[string]any)["email"] != u2UUID {
		t.Fatalf("expected ONLY missing u2 to be added (no duplicate u1), got %#v", clients)
	}

	// Next stats poll for u1 (+1000 bytes): MUST bill ONLY +1000, NOT double-bill 500,000!
	runner.statsJSON = `{"stat": [
		{"name": "user>>>` + u1UUID + `>>>traffic>>>uplink", "value": 501000},
		{"name": "user>>>` + u1UUID + `>>>traffic>>>downlink", "value": 501000}
	]}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats post-drift: %v", err)
	}
	d := hook.SnapshotDelta()
	if got := d["vless-in"]["1"]; got != [2]int64{1000, 1000} {
		t.Fatalf("delta for unaffected u1 = %v, want [1000 1000] (must not double-bill!)", got)
	}
}

func TestXraySelfHealFallbackWhenInboundUserCountUnsupported(t *testing.T) {
	u1UUID := "ffffffff-0000-0000-0000-000000000001"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON:    map[string]string{"vless-in": `{}`},
		inboundUserCountErr: fmt.Errorf("unknown subcommand inboundusercount"),
		statsJSON:           `{}`,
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

	u1 := panelapi.User{ID: 1, UUID: u1UUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// Simulate restart with legacy xray lacking inboundusercount.
	runner.simulateXrayRestart()
	aduBefore := len(runner.aduPayloads)
	subBefore := len(runner.subcmds)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("fallback self-heal: %v", err)
	}
	if len(runner.aduPayloads) != aduBefore+1 {
		t.Fatalf("expected adu via inbounduser fallback, got %d", len(runner.aduPayloads)-aduBefore)
	}
	// Verify inbounduser was called ONCE (reused from fallback, not duplicated).
	inboundUserCalls := 0
	for _, s := range runner.subcmds[subBefore:] {
		if s == "inbounduser" {
			inboundUserCalls++
		}
	}
	if inboundUserCalls != 1 {
		t.Fatalf("expected 1 inbounduser fallback call, got %d (%v)", inboundUserCalls, runner.subcmds[subBefore:])
	}
}

func TestXrayStartAttachRetriesUntilAPIReady(t *testing.T) {
	runner := &fakeXrayRunner{
		lsiFailTimes: 2,
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON: map[string]string{"vless-in": `{}`},
		statsJSON:        `{}`,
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
	engine.startRetryTimeout = 200 * time.Millisecond
	engine.startRetryInterval = 5 * time.Millisecond

	if err := engine.Start(); err != nil {
		t.Fatalf("Start with delayed API readiness failed: %v", err)
	}
	lsiCalls := 0
	for _, s := range runner.subcmds {
		if s == "lsi" {
			lsiCalls++
		}
	}
	if lsiCalls != 3 {
		t.Fatalf("expected 3 lsi attempts (2 fail + 1 pass), got %d", lsiCalls)
	}
}
