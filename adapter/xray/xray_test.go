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
	lsiJSON                string
	lsiFailTimes           int
	inboundUsersJSON       map[string]string
	inboundUserCountErr    error
	lsrulesJSON            string
	lsoJSON                string
	statsJSON              string
	trackEgress            bool
	enforceUniqueOutbounds bool
	enforceStrictUsers     bool
	failOnce               map[string]error

	liveByTag    map[string]map[string]bool // auto-tracked live emails when nil -> initialized from inboundUsersJSON
	liveOutTags  map[string]bool            // tracked when trackEgress=true
	liveRuleTags map[string]bool            // tracked when trackEgress=true

	calls       [][]string
	subcmds     []string
	aduPayloads []map[string]any
	adoPayloads []map[string]any
	adrPayloads []map[string]any
	rmuCalls    [][]string
	rmrCalls    [][]string
	rmoCalls    [][]string
}

func (f *fakeXrayRunner) ensureEgressTracked() {
	if !f.trackEgress {
		return
	}
	if f.liveOutTags == nil {
		f.liveOutTags = make(map[string]bool)
		if f.lsoJSON != "" {
			if tags, err := parseListOutboundsJSON([]byte(f.lsoJSON), ""); err == nil {
				for _, t := range tags {
					f.liveOutTags[t] = true
				}
			}
		}
	}
	if f.liveRuleTags == nil {
		f.liveRuleTags = make(map[string]bool)
		if f.lsrulesJSON != "" {
			if tags, err := parseListRulesJSON([]byte(f.lsrulesJSON), ""); err == nil {
				for _, t := range tags {
					f.liveRuleTags[t] = true
				}
			}
		}
	}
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
	if f.failOnce != nil {
		if err, ok := f.failOnce[sub]; ok && err != nil {
			delete(f.failOnce, sub)
			return nil, nil, err
		}
	}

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
		if f.liveByTag != nil {
			if m, ok := f.liveByTag[tag]; ok {
				var users []map[string]any
				for em := range m {
					users = append(users, map[string]any{"email": em})
				}
				b, _ := json.Marshal(map[string]any{"users": users})
				return b, nil, nil
			}
		}
		return []byte(`{}`), nil, nil
	case "lsrules":
		if f.trackEgress {
			f.ensureEgressTracked()
			var rules []map[string]any
			for rt := range f.liveRuleTags {
				rules = append(rules, map[string]any{"ruleTag": rt})
			}
			b, _ := json.Marshal(map[string]any{"rules": rules})
			return b, nil, nil
		}
		if f.lsrulesJSON == "" {
			return []byte(`{}`), nil, nil
		}
		return []byte(f.lsrulesJSON), nil, nil
	case "lso":
		if f.trackEgress {
			f.ensureEgressTracked()
			var outs []map[string]any
			for ot := range f.liveOutTags {
				outs = append(outs, map[string]any{"tag": ot})
			}
			b, _ := json.Marshal(map[string]any{"outbounds": outs})
			return b, nil, nil
		}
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
		if f.enforceStrictUsers {
			if inbs, ok := m["inbounds"].([]any); ok {
				for _, rawInb := range inbs {
					inb, _ := rawInb.(map[string]any)
					tag, _ := inb["tag"].(string)
					live := f.ensureLive(tag)
					if settings, ok := inb["settings"].(map[string]any); ok {
						if clients, ok := settings["clients"].([]any); ok {
							for _, rawC := range clients {
								c, _ := rawC.(map[string]any)
								if em, _ := c["email"].(string); em != "" && live[em] {
									return nil, nil, fmt.Errorf("user %s already exists in %s", em, tag)
								}
							}
						}
					}
				}
			}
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
		if f.trackEgress {
			f.ensureEgressTracked()
			if outs, ok := m["outbounds"].([]any); ok {
				for _, rawO := range outs {
					o, _ := rawO.(map[string]any)
					if tag, _ := o["tag"].(string); tag != "" {
						if f.enforceUniqueOutbounds && f.liveOutTags[tag] {
							return nil, nil, fmt.Errorf("duplicate outbound tag: %s", tag)
						}
						f.liveOutTags[tag] = true
					}
				}
			}
		}
		f.adoPayloads = append(f.adoPayloads, m)
		return []byte(`{}`), nil, nil
	case "adrules":
		m, err := readLastArgJSON(args)
		if err != nil {
			return nil, nil, err
		}
		if f.trackEgress {
			f.ensureEgressTracked()
			if routing, ok := m["routing"].(map[string]any); ok {
				if rules, ok := routing["rules"].([]any); ok {
					for _, rawR := range rules {
						r, _ := rawR.(map[string]any)
						if rt, _ := r["ruleTag"].(string); rt != "" {
							f.liveRuleTags[rt] = true
						}
					}
				}
			}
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
			if f.enforceStrictUsers {
				for _, em := range emails {
					if !live[em] {
						return nil, nil, fmt.Errorf("user %s not found in %s", em, tag)
					}
				}
			}
			for _, em := range emails {
				delete(live, em)
			}
		}
		return []byte("Removed user(s)"), nil, nil
	case "rmrules":
		f.rmrCalls = append(f.rmrCalls, append([]string(nil), args[2:]...))
		if f.trackEgress {
			f.ensureEgressTracked()
			for _, a := range args[2:] {
				if !strings.HasPrefix(a, "-") {
					delete(f.liveRuleTags, a)
				}
			}
		}
		return []byte(`{}`), nil, nil
	case "rmo":
		f.rmoCalls = append(f.rmoCalls, append([]string(nil), args[2:]...))
		if f.trackEgress {
			f.ensureEgressTracked()
			for _, a := range args[2:] {
				if !strings.HasPrefix(a, "-") {
					delete(f.liveOutTags, a)
				}
			}
		}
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
			ServerName:  "board.example.com",
			Dest:        "board.example.com",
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
			{Tag: "ss-hop", Protocol: "shadowsocks", Server: "198.51.100.14", Port: 8388, Method: "2022-blake3-aes-128-gcm", Password: "secret"},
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

func TestXrayPeriodicFullReconcileDetectsSameCountSetDrift(t *testing.T) {
	uAUUID := "11111111-1111-1111-1111-00000000000a"
	uBUUID := "22222222-2222-2222-2222-00000000000b"
	uCUUID := "33333333-3333-3333-3333-00000000000c"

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

	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	engine.nowFn = func() time.Time { return now }
	engine.fullReconcileInterval = 5 * time.Minute

	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	uA := panelapi.User{ID: 1, UUID: uAUUID}
	uB := panelapi.User{ID: 2, UUID: uBUUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{uA, uB}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// Simulate same-count set drift: live Xray has {A, C} while panel expects {A, B}.
	runner.liveByTag["vless-in"] = map[string]bool{uAUUID: true, uCUUID: true}
	runner.inboundUsersJSON = nil // serve dynamically from liveByTag

	// At +1m (< 5m): fast path sees count 2 == 2 (no heavy inbounduser scan yet).
	now = now.Add(1 * time.Minute)
	subBeforeFast := len(runner.subcmds)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{uA, uB}); err != nil {
		t.Fatalf("fast tick: %v", err)
	}
	if got := strings.Join(runner.subcmds[subBeforeFast:], ","); got != "inboundusercount" {
		t.Fatalf("expected fast tick to only run inboundusercount, got %q", got)
	}

	// At +5m: periodic full reconciliation fetches inbounduser, removes C, and adds B!
	now = now.Add(4 * time.Minute)
	rmuBefore := len(runner.rmuCalls)
	aduBefore := len(runner.aduPayloads)
	if err := userMgr.ApplyEngine(engine, []panelapi.User{uA, uB}); err != nil {
		t.Fatalf("periodic full reconcile: %v", err)
	}
	if len(runner.rmuCalls) != rmuBefore+1 || !strings.Contains(strings.Join(runner.rmuCalls[rmuBefore], " "), uCUUID) {
		t.Fatalf("expected rmu of stray user C, got %v", runner.rmuCalls[rmuBefore:])
	}
	if len(runner.aduPayloads) != aduBefore+1 {
		t.Fatalf("expected adu of missing user B, got %d payloads", len(runner.aduPayloads)-aduBefore)
	}
	if !runner.liveByTag["vless-in"][uAUUID] || !runner.liveByTag["vless-in"][uBUUID] || runner.liveByTag["vless-in"][uCUUID] {
		t.Fatalf("live set after periodic reconcile = %v, want {A, B}", runner.liveByTag["vless-in"])
	}
}

func TestXrayEmptyPanelRemovesStrayLiveUserImmediately(t *testing.T) {
	uCUUID := "33333333-0000-0000-0000-00000000000c"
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

	// Sync empty panel list -> expectedLiveCount == 0.
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatalf("initial empty apply: %v", err)
	}

	// Inject stray user C in live Xray while panel remains empty.
	runner.ensureLive("vless-in")[uCUUID] = true
	runner.inboundUsersJSON = nil

	rmuBefore := len(runner.rmuCalls)
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatalf("empty panel drift heal: %v", err)
	}
	if len(runner.rmuCalls) != rmuBefore+1 || !strings.Contains(strings.Join(runner.rmuCalls[rmuBefore], " "), uCUUID) {
		t.Fatalf("expected immediate rmu of stray user C on empty panel, got %v", runner.rmuCalls[rmuBefore:])
	}
	if len(runner.liveByTag["vless-in"]) != 0 {
		t.Fatalf("expected 0 live users after cleanup, got %v", runner.liveByTag["vless-in"])
	}
}

func TestXrayIndependentEgressReconcileWhenUsersIntact(t *testing.T) {
	u1UUID := "aaaaaaaa-2222-3333-4444-000000000001"

	t.Run("per-user-passthrough", func(t *testing.T) {
		runner := &fakeXrayRunner{
			lsiJSON: `{
				"inbounds": [{
					"tag": "vless-in",
					"receiverSettings": {"portList": 443},
					"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
				}]
			}`,
			inboundUsersJSON:       map[string]string{"vless-in": `{}`},
			trackEgress:            true,
			enforceUniqueOutbounds: true,
		}
		now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
		userMgr := core.NewUserManager(0)
		hook := core.NewTrafficHook(userMgr)
		engine, err := NewEngineWithRunner(core.AttachOptions{
			BinaryPath: "xray",
			APIAddr:    "127.0.0.1:10085",
			EgressProxy: &core.EgressEndpoint{
				Host: "127.0.0.1", Port: 10809, Username: "u", Password: "p", UserPassthrough: true,
			},
		}, hook, runner)
		if err != nil {
			t.Fatal(err)
		}
		engine.nowFn = func() time.Time { return now }
		engine.fullReconcileInterval = 5 * time.Minute
		if err := engine.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}

		u1 := panelapi.User{ID: 1, UUID: u1UUID}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		runner.inboundUsersJSON = nil

		// Delete ONLY the routing rule in Xray (outbound & inbound user remain intact!).
		delete(runner.liveRuleTags, egressUserRuleTag(u1UUID))

		// Advance clock past periodic egress check interval -> must detect orphan outbound,
		// remove it via rmo, and cleanly re-inject ado -> adrules without touching users!
		now = now.Add(5 * time.Minute)
		adoBefore := len(runner.adoPayloads)
		adrBefore := len(runner.adrPayloads)
		aduBefore := len(runner.aduPayloads)
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatalf("periodic egress reconcile: %v", err)
		}
		if len(runner.adoPayloads) != adoBefore+1 || len(runner.adrPayloads) != adrBefore+1 {
			t.Fatalf("expected egress re-injection, got ado=%d adrules=%d", len(runner.adoPayloads)-adoBefore, len(runner.adrPayloads)-adrBefore)
		}
		if len(runner.aduPayloads) != aduBefore {
			t.Fatalf("inbound user was intact; expected 0 adu calls, got %d", len(runner.aduPayloads)-aduBefore)
		}
		if !runner.liveOutTags[egressUserOutboundTag(u1UUID)] || !runner.liveRuleTags[egressUserRuleTag(u1UUID)] {
			t.Fatalf("expected both outbound and rule restored, outs=%v rules=%v", runner.liveOutTags, runner.liveRuleTags)
		}
	})

	t.Run("shared-egress", func(t *testing.T) {
		runner := &fakeXrayRunner{
			lsiJSON: `{
				"inbounds": [{
					"tag": "vless-in",
					"receiverSettings": {"portList": 443},
					"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
				}]
			}`,
			inboundUsersJSON:       map[string]string{"vless-in": `{}`},
			trackEgress:            true,
			enforceUniqueOutbounds: true,
		}
		now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
		userMgr := core.NewUserManager(500)
		hook := core.NewTrafficHook(userMgr)
		engine, err := NewEngineWithRunner(core.AttachOptions{
			BinaryPath: "xray",
			APIAddr:    "127.0.0.1:10085",
			EgressProxy: &core.EgressEndpoint{
				Host: "127.0.0.1", Port: 10809, Username: "u", Password: "p",
			},
		}, hook, runner)
		if err != nil {
			t.Fatal(err)
		}
		engine.nowFn = func() time.Time { return now }
		engine.fullReconcileInterval = 5 * time.Minute
		if err := engine.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		u1 := panelapi.User{ID: 1, UUID: u1UUID}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		runner.inboundUsersJSON = nil

		// Delete ONLY shared egress rule while inbound user stays intact.
		delete(runner.liveRuleTags, sharedEgressRuleTag)

		now = now.Add(5 * time.Minute)
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatalf("periodic shared egress reconcile: %v", err)
		}
		if !runner.liveOutTags[sharedEgressOutTag] || !runner.liveRuleTags[sharedEgressRuleTag] {
			t.Fatalf("expected shared egress restored, outs=%v rules=%v", runner.liveOutTags, runner.liveRuleTags)
		}
	})
}

func TestXrayMultiInboundSingleDriftHealsAllInboundsEgress(t *testing.T) {
	u1UUID := "11111111-aaaa-1111-1111-000000000001"
	u2UUID := "22222222-aaaa-2222-2222-000000000002"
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
		inboundUsersJSON:       map[string]string{"vless-node-1": `{}`, "vless-node-2": `{}`},
		trackEgress:            true,
		enforceUniqueOutbounds: true,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "u", Password: "p", UserPassthrough: true,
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
	byInb := map[string][]panelapi.User{
		"vless-node-1": {u1},
		"vless-node-2": {u2},
	}
	if err := userMgr.ApplyEngineByInbound(engine, byInb); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	runner.inboundUsersJSON = nil

	// Simulate: ONLY vless-node-1 loses its user, vless-node-2 keeps its user,
	// YET BOTH inbounds lost their egress rules/outbounds!
	runner.liveByTag["vless-node-1"] = map[string]bool{}
	runner.liveOutTags = map[string]bool{}
	runner.liveRuleTags = map[string]bool{}

	if err := userMgr.ApplyEngineByInbound(engine, byInb); err != nil {
		t.Fatalf("multi-inbound drift heal: %v", err)
	}
	em1 := "vless-node-1|" + u1UUID
	em2 := "vless-node-2|" + u2UUID
	for _, em := range []string{em1, em2} {
		if !runner.liveOutTags[egressUserOutboundTag(em)] || !runner.liveRuleTags[egressUserRuleTag(em)] {
			t.Fatalf("expected egress restored for %s, outs=%v rules=%v", em, runner.liveOutTags, runner.liveRuleTags)
		}
	}
}

func TestXrayEgressDirtyBitRecoversFromAdoSuccessAdrulesFailure(t *testing.T) {
	u1UUID := "aaaaaaaa-5555-6666-7777-000000000001"
	runner := &fakeXrayRunner{
		lsiJSON: `{
			"inbounds": [{
				"tag": "vless-in",
				"receiverSettings": {"portList": 443},
				"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
			}]
		}`,
		inboundUsersJSON:       map[string]string{"vless-in": `{}`},
		trackEgress:            true,
		enforceUniqueOutbounds: true,
		failOnce:               map[string]error{"adrules": fmt.Errorf("injected adrules failure")},
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "xray",
		APIAddr:    "127.0.0.1:10085",
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "u", Password: "p", UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	u1 := panelapi.User{ID: 1, UUID: u1UUID}
	// First apply: ado succeeds, adrules fails -> orphan outbound left in live Xray, egressDirty must be set!
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err == nil {
		t.Fatalf("expected error from injected adrules failure")
	}
	if !engine.egressDirty {
		t.Fatalf("expected engine.egressDirty=true after adrules failure")
	}
	if !runner.liveOutTags[egressUserOutboundTag(u1UUID)] || runner.liveRuleTags[egressUserRuleTag(u1UUID)] {
		t.Fatalf("expected orphan outbound without rule after partial failure, outs=%v rules=%v", runner.liveOutTags, runner.liveRuleTags)
	}

	// Next tick: dirty bit forces full egress reconciliation -> cleans orphan via rmo,
	// then cleanly executes ado -> adrules -> adu without hitting duplicate outbound tag!
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("recovery after partial ado/adrules failure failed: %v", err)
	}
	if engine.egressDirty {
		t.Fatalf("expected engine.egressDirty=false after successful recovery")
	}
	if !runner.liveOutTags[egressUserOutboundTag(u1UUID)] || !runner.liveRuleTags[egressUserRuleTag(u1UUID)] || !runner.liveByTag["vless-in"][u1UUID] {
		t.Fatalf("expected full recovery (outbound, rule, inbound user), outs=%v rules=%v live=%v",
			runner.liveOutTags, runner.liveRuleTags, runner.liveByTag["vless-in"])
	}
}

func TestXrayInboundDirtyBitRecoversFromPartialAddFailure(t *testing.T) {
	u1UUID := "11111111-9999-0000-0000-000000000001"
	u2UUID := "22222222-9999-0000-0000-000000000002"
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
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	runner.inboundUsersJSON = nil

	// Swap u1 -> u2, inject failure on adu AFTER rmu removes u1.
	runner.failOnce = map[string]error{"adu": fmt.Errorf("injected adu failure")}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u2}); err == nil {
		t.Fatalf("expected error from injected adu failure")
	}
	if !engine.dirtyInbounds["vless-in"] {
		t.Fatalf("expected dirtyInbounds[vless-in]=true after adu failure")
	}

	// Next tick: dirtyInbounds forces live inbounduser fetch and converges to {u2} cleanly.
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u2}); err != nil {
		t.Fatalf("recovery after partial rmu/adu failure: %v", err)
	}
	if engine.dirtyInbounds["vless-in"] {
		t.Fatalf("expected dirtyInbounds[vless-in]=false after recovery")
	}
	if runner.liveByTag["vless-in"][u1UUID] || !runner.liveByTag["vless-in"][u2UUID] {
		t.Fatalf("expected live={u2}, got %v", runner.liveByTag["vless-in"])
	}
}

func countSubcmd(subcmds []string, target string) int {
	n := 0
	for _, s := range subcmds {
		if s == target {
			n++
		}
	}
	return n
}

func extractRMUEmails(args []string) []string {
	var emails []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			emails = append(emails, a)
		}
	}
	return emails
}

func extractADUClientCreds(t *testing.T, payload map[string]any) map[string]string {
	t.Helper()
	out := make(map[string]string)
	inbs, ok := payload["inbounds"].([]any)
	if !ok || len(inbs) != 1 {
		t.Fatalf("expected 1 inbound in adu payload, got %v", payload)
	}
	inb := inbs[0].(map[string]any)
	settings := inb["settings"].(map[string]any)
	clients := settings["clients"].([]any)
	for _, rawC := range clients {
		c := rawC.(map[string]any)
		em, _ := c["email"].(string)
		if _, dup := out[em]; dup {
			t.Fatalf("duplicate client email %q in adu payload: %v", em, clients)
		}
		pass, _ := c["password"].(string)
		if pass == "" {
			pass, _ = c["id"].(string)
		}
		out[em] = pass
	}
	return out
}

func TestXrayFullReconcileUpdatesRotatedTrojanAndShadowsocksPasswords(t *testing.T) {
	u1UUID := "11111111-aaaa-bbbb-cccc-000000000001"
	u2UUID := "22222222-aaaa-bbbb-cccc-000000000002"
	u3UUID := "33333333-aaaa-bbbb-cccc-000000000003"

	protocols := []struct {
		name           string
		tag            string
		lsiJSON        string
		accountKeyName string
	}{
		{
			name: "trojan",
			tag:  "trojan-in",
			lsiJSON: `{
				"inbounds": [{
					"tag": "trojan-in",
					"receiverSettings": {"portList": 443},
					"proxySettings": {"_TypedMessage_": "xray.proxy.trojan.ServerConfig"}
				}]
			}`,
			accountKeyName: "password",
		},
		{
			name: "shadowsocks",
			tag:  "ss-in",
			lsiJSON: `{
				"inbounds": [{
					"tag": "ss-in",
					"receiverSettings": {"portList": 8388},
					"proxySettings": {"_TypedMessage_": "xray.proxy.shadowsocks.ServerConfig", "method": "aes-256-gcm"}
				}]
			}`,
			accountKeyName: "password",
		},
		{
			name: "shadowsocks2022",
			tag:  "ss2022-in",
			lsiJSON: `{
				"inbounds": [{
					"tag": "ss2022-in",
					"receiverSettings": {"portList": 8389},
					"proxySettings": {
						"_TypedMessage_": "xray.proxy.shadowsocks_2022.MultiUserServerConfig",
						"method": "2022-blake3-aes-128-gcm",
						"key": "c2VydmVyLWtleS0xMjM0NTY="
					}
				}]
			}`,
			accountKeyName: "key",
		},
	}

	for _, tc := range protocols {
		t.Run("periodic-layer1/"+tc.name, func(t *testing.T) {
			runner := &fakeXrayRunner{
				lsiJSON:            tc.lsiJSON,
				inboundUsersJSON:   map[string]string{tc.tag: `{}`},
				statsJSON:          `{}`,
				enforceStrictUsers: true,
			}
			now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
			userMgr := core.NewUserManager(0)
			hook := core.NewTrafficHook(userMgr)
			engine, err := NewEngineWithRunner(core.AttachOptions{
				BinaryPath: "xray",
				APIAddr:    "127.0.0.1:10085",
			}, hook, runner)
			if err != nil {
				t.Fatal(err)
			}
			engine.nowFn = func() time.Time { return now }
			engine.fullReconcileInterval = 5 * time.Minute
			if err := engine.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}

			u1Old := panelapi.User{ID: 1, UUID: u1UUID, Password: "pass-old-1"}
			u2 := panelapi.User{ID: 2, UUID: u2UUID, Password: "pass-keep-2"}
			if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Old, u2}); err != nil {
				t.Fatalf("initial apply: %v", err)
			}

			// Clear static JSON so inbounduser returns ONLY {"email": ...} (no account field),
			// exercising Layer 1 (core.UserChanges) on the periodic full-reconcile tick.
			runner.inboundUsersJSON = nil
			inbCallsBefore := countSubcmd(runner.subcmds, "inbounduser")
			rmuBefore := len(runner.rmuCalls)
			aduBefore := len(runner.aduPayloads)
			subBefore := len(runner.subcmds)

			now = now.Add(5 * time.Minute)
			u1New := panelapi.User{ID: 1, UUID: u1UUID, Password: "pass-rotated-1"}
			if err := userMgr.ApplyEngine(engine, []panelapi.User{u1New, u2}); err != nil {
				t.Fatalf("periodic full-reconcile password rotation failed: %v", err)
			}

			if got := countSubcmd(runner.subcmds, "inbounduser"); got != inbCallsBefore+1 {
				t.Fatalf("expected periodic full reconcile to fetch inbounduser once, delta=%d", got-inbCallsBefore)
			}
			if len(runner.rmuCalls) != rmuBefore+1 {
				t.Fatalf("expected exactly 1 rmu call for rotated user, got %v", runner.rmuCalls[rmuBefore:])
			}
			rmuEmails := extractRMUEmails(runner.rmuCalls[rmuBefore])
			if len(rmuEmails) != 1 || rmuEmails[0] != u1UUID {
				t.Fatalf("expected rmu=[%s] only (unchanged user must not be touched), got %v", u1UUID, rmuEmails)
			}
			if len(runner.aduPayloads) != aduBefore+1 {
				t.Fatalf("expected exactly 1 adu call for rotated user, got %d", len(runner.aduPayloads)-aduBefore)
			}
			creds := extractADUClientCreds(t, runner.aduPayloads[aduBefore])
			if len(creds) != 1 || creds[u1UUID] != "pass-rotated-1" {
				t.Fatalf("expected adu with {%s: pass-rotated-1} only, got %v", u1UUID, creds)
			}
			rmuIdx, aduIdx := -1, -1
			for i, s := range runner.subcmds[subBefore:] {
				if s == "rmu" && rmuIdx < 0 {
					rmuIdx = i
				}
				if s == "adu" && aduIdx < 0 {
					aduIdx = i
				}
			}
			if rmuIdx < 0 || aduIdx < 0 || rmuIdx >= aduIdx {
				t.Fatalf("expected rmu strictly before adu, subcmds=%v", runner.subcmds[subBefore:])
			}
		})

		t.Run("cold-attach-layer2/"+tc.name, func(t *testing.T) {
			initialUsersJSON := fmt.Sprintf(`{
				"users": [
					{"email": %q, "account": {%q: "stale-pass-1"}},
					{"email": %q, "account": {%q: "keep-pass-2"}},
					{"email": %q}
				]
			}`, u1UUID, tc.accountKeyName, u2UUID, tc.accountKeyName, u3UUID)

			runner := &fakeXrayRunner{
				lsiJSON:            tc.lsiJSON,
				inboundUsersJSON:   map[string]string{tc.tag: initialUsersJSON},
				statsJSON:          `{}`,
				enforceStrictUsers: true,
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

			// Cold attach: len(old)==0. Layer 2 must reconcile u1 (stale live credential),
			// leave u2 (matching credential) and u3 (missing account field) untouched.
			u1 := panelapi.User{ID: 1, UUID: u1UUID, Password: "fresh-pass-1"}
			u2 := panelapi.User{ID: 2, UUID: u2UUID, Password: "keep-pass-2"}
			u3 := panelapi.User{ID: 3, UUID: u3UUID, Password: "any-pass-3"}
			if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2, u3}); err != nil {
				t.Fatalf("cold attach apply failed: %v", err)
			}

			if len(runner.rmuCalls) != 1 {
				t.Fatalf("expected exactly 1 rmu call for stale credential user, got %v", runner.rmuCalls)
			}
			rmuEmails := extractRMUEmails(runner.rmuCalls[0])
			if len(rmuEmails) != 1 || rmuEmails[0] != u1UUID {
				t.Fatalf("expected rmu=[%s] only, got %v", u1UUID, rmuEmails)
			}
			if len(runner.aduPayloads) != 1 {
				t.Fatalf("expected exactly 1 adu call for stale credential user, got %d", len(runner.aduPayloads))
			}
			creds := extractADUClientCreds(t, runner.aduPayloads[0])
			if len(creds) != 1 || creds[u1UUID] != "fresh-pass-1" {
				t.Fatalf("expected adu with {%s: fresh-pass-1} only, got %v", u1UUID, creds)
			}
		})
	}
}

func TestXrayDirtyInboundRecoversWhenUnsynced(t *testing.T) {
	staleUUID := "00000000-dddd-0000-0000-000000000000"
	strayCUUID := "33333333-dddd-0000-0000-00000000000c"
	u1UUID := "11111111-dddd-0000-0000-000000000001"
	u2UUID := "22222222-dddd-0000-0000-000000000002"
	vlessLSI := `{
		"inbounds": [{
			"tag": "vless-in",
			"receiverSettings": {"portList": 443},
			"proxySettings": {"_TypedMessage_": "xray.proxy.vless.inbound.Config", "decryption": "none"}
		}]
	}`

	t.Run("initial-sync-partial-failure", func(t *testing.T) {
		runner := &fakeXrayRunner{
			lsiJSON: vlessLSI,
			liveByTag: map[string]map[string]bool{
				"vless-in": {staleUUID: true, u1UUID: true},
			},
			statsJSON:          `{}`,
			enforceStrictUsers: true,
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
		// rmu(stale) succeeds, then adu(u2) fails while e.synced["vless-in"] is still false.
		runner.failOnce = map[string]error{"adu": fmt.Errorf("injected adu failure")}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err == nil {
			t.Fatalf("expected error from injected adu failure")
		}
		if engine.synced["vless-in"] {
			t.Fatalf("expected synced[vless-in]=false after partial initial sync failure")
		}
		if !engine.dirtyInbounds["vless-in"] {
			t.Fatalf("expected dirtyInbounds[vless-in]=true after partial initial sync failure")
		}
		if runner.liveByTag["vless-in"][staleUUID] {
			t.Fatalf("expected stale user already removed from live Xray")
		}

		inbBefore := countSubcmd(runner.subcmds, "inbounduser")
		rmuBefore := len(runner.rmuCalls)

		// Retry tick MUST re-fetch inbounduser despite synced==false, MUST NOT re-call rmu(stale),
		// and must converge cleanly to {u1, u2}.
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
			t.Fatalf("retry after initial-sync partial failure failed: %v", err)
		}
		if got := countSubcmd(runner.subcmds, "inbounduser"); got != inbBefore+1 {
			t.Fatalf("expected retry tick to fetch inbounduser once, delta=%d", got-inbBefore)
		}
		if len(runner.rmuCalls) != rmuBefore {
			t.Fatalf("expected 0 additional rmu calls on retry, got %v", runner.rmuCalls[rmuBefore:])
		}
		if engine.dirtyInbounds["vless-in"] || !engine.synced["vless-in"] {
			t.Fatalf("expected dirty=false synced=true, got dirty=%v synced=%v", engine.dirtyInbounds["vless-in"], engine.synced["vless-in"])
		}
		live := runner.liveByTag["vless-in"]
		if len(live) != 2 || !live[u1UUID] || !live[u2UUID] {
			t.Fatalf("expected live={u1, u2}, got %v", live)
		}
	})

	t.Run("full-reconcile-partial-failure", func(t *testing.T) {
		runner := &fakeXrayRunner{
			lsiJSON:            vlessLSI,
			inboundUsersJSON:   map[string]string{"vless-in": `{}`},
			statsJSON:          `{}`,
			enforceStrictUsers: true,
		}
		now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
		userMgr := core.NewUserManager(0)
		hook := core.NewTrafficHook(userMgr)
		engine, err := NewEngineWithRunner(core.AttachOptions{
			BinaryPath: "xray",
			APIAddr:    "127.0.0.1:10085",
		}, hook, runner)
		if err != nil {
			t.Fatal(err)
		}
		engine.nowFn = func() time.Time { return now }
		engine.fullReconcileInterval = 5 * time.Minute
		if err := engine.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}

		u1 := panelapi.User{ID: 1, UUID: u1UUID}
		u2 := panelapi.User{ID: 2, UUID: u2UUID}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		runner.inboundUsersJSON = nil
		runner.liveByTag["vless-in"][strayCUUID] = true

		// Trigger periodic 5m full reconcile: Stage 1 sets synced=false, Stage 2 removes strayC,
		// Stage 4 fails on adu(u2).
		now = now.Add(5 * time.Minute)
		runner.failOnce = map[string]error{"adu": fmt.Errorf("injected adu failure")}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err == nil {
			t.Fatalf("expected error from injected adu failure")
		}
		if engine.synced["vless-in"] {
			t.Fatalf("expected synced[vless-in]=false after partial full-reconcile failure")
		}
		if !engine.dirtyInbounds["vless-in"] {
			t.Fatalf("expected dirtyInbounds[vless-in]=true after partial full-reconcile failure")
		}
		if runner.liveByTag["vless-in"][strayCUUID] {
			t.Fatalf("expected strayC already removed from live Xray")
		}

		inbBefore := countSubcmd(runner.subcmds, "inbounduser")
		rmuBefore := len(runner.rmuCalls)

		// Retry tick (only 10s later, well before next 5m interval) MUST refresh inbounduser
		// because dirtyInbounds is checked even when synced==false, MUST NOT re-call rmu(strayC),
		// and must converge to {u1, u2}.
		now = now.Add(10 * time.Second)
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
			t.Fatalf("retry after full-reconcile partial failure failed: %v", err)
		}
		if got := countSubcmd(runner.subcmds, "inbounduser"); got != inbBefore+1 {
			t.Fatalf("expected retry tick to fetch inbounduser once, delta=%d", got-inbBefore)
		}
		if len(runner.rmuCalls) != rmuBefore {
			t.Fatalf("expected 0 additional rmu calls on retry, got %v", runner.rmuCalls[rmuBefore:])
		}
		if engine.dirtyInbounds["vless-in"] || !engine.synced["vless-in"] {
			t.Fatalf("expected dirty=false synced=true, got dirty=%v synced=%v", engine.dirtyInbounds["vless-in"], engine.synced["vless-in"])
		}
		live := runner.liveByTag["vless-in"]
		if len(live) != 2 || !live[u1UUID] || !live[u2UUID] {
			t.Fatalf("expected live={u1, u2}, got %v", live)
		}
	})

	t.Run("start-inbounduser-failure-refetches-live", func(t *testing.T) {
		runner := &fakeXrayRunner{
			lsiJSON: vlessLSI,
			liveByTag: map[string]map[string]bool{
				"vless-in": {staleUUID: true, u1UUID: true},
			},
			statsJSON:          `{}`,
			enforceStrictUsers: true,
			failOnce:           map[string]error{"inbounduser": fmt.Errorf("transient start inbounduser error")},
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
		if engine.liveUsers["vless-in"] != nil {
			t.Fatalf("expected nil liveUsers after failed Start inbounduser, got %v", engine.liveUsers["vless-in"])
		}

		u1 := panelapi.User{ID: 1, UUID: u1UUID}
		u2 := panelapi.User{ID: 2, UUID: u2UUID}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
			t.Fatalf("first apply after Start inbounduser failure failed: %v", err)
		}
		if engine.dirtyInbounds["vless-in"] || !engine.synced["vless-in"] {
			t.Fatalf("expected dirty=false synced=true, got dirty=%v synced=%v", engine.dirtyInbounds["vless-in"], engine.synced["vless-in"])
		}
		live := runner.liveByTag["vless-in"]
		if len(live) != 2 || !live[u1UUID] || !live[u2UUID] {
			t.Fatalf("expected live={u1, u2}, got %v", live)
		}
	})
}
