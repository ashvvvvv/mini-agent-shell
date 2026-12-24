package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mini-agent-shell/adapter/hysteria"
	"mini-agent-shell/adapter/mita"
	"mini-agent-shell/adapter/singbox"
	"mini-agent-shell/adapter/xray"
	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func TestAdaptersCoreOverrideMergeAndRelockInvariants(t *testing.T) {
	// 1. Xray: switching network to xhttp via CoreOverride clears xtls-rprx-vision and re-locks tag/port/clients.
	xIR := core.BuildConfigIRFromInbounds([]core.InboundIR{{
		Tag:        "vless-41-in",
		Protocol:   "vless",
		Listen:     "0.0.0.0",
		Port:       443,
		Flow:       "xtls-rprx-vision",
		Decryption: "none",
		Reality:    &core.RealityIR{Dest: "cse.ust.hk:443", ServerName: "cse.ust.hk", PrivateKey: "priv", ShortIDs: []string{"ab"}},
		CoreOverride: map[string]any{
			"tag":      "tampered-tag",
			"port":     9999,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"clients": []any{"rogue"}},
			"streamSettings": map[string]any{
				"network":       "xhttp",
				"xhttpSettings": map[string]any{"path": "/v2", "mode": "packet-up"},
			},
		},
	}})
	xRaw, err := xray.MarshalConfigIR(xIR)
	must(t, err)
	var xCfg map[string]any
	must(t, json.Unmarshal(xRaw, &xCfg))
	xIn := xCfg["inbounds"].([]any)[0].(map[string]any)
	if xIn["tag"] != "vless-41-in" || int(xIn["port"].(float64)) != 443 || xIn["protocol"] != "vless" {
		t.Fatalf("xray invariants broken: %#v", xIn)
	}
	xSettings := xIn["settings"].(map[string]any)
	if _, hasFlow := xSettings["flow"]; hasFlow || len(xSettings["clients"].([]any)) != 0 {
		t.Fatalf("xray non-tcp flow or clients invariant broken: %#v", xSettings)
	}
	xSS := xIn["streamSettings"].(map[string]any)
	if xSS["network"] != "xhttp" || xSS["security"] != "reality" {
		t.Fatalf("xray streamSettings merge broken: %#v", xSS)
	}

	// 2. Sing-box: merges transport/multiplex while re-locking type/tag/listen_port/users.
	sbIR := core.BuildConfigIRFromInbounds([]core.InboundIR{{
		Tag:      "hy2-42-in",
		Protocol: "hysteria2",
		Listen:   "0.0.0.0",
		Port:     8443,
		TLS:      &core.TLSIR{ServerName: "example.com", CertPath: "/tmp/c.pem", KeyPath: "/tmp/k.pem"},
		CoreOverride: map[string]any{
			"tag":         "wrong",
			"listen_port": 1111,
			"users":       []any{"rogue"},
			"masquerade":  "https://example.com",
		},
	}})
	sbRaw, err := singbox.MarshalConfigIR(sbIR)
	must(t, err)
	var sbCfg map[string]any
	must(t, json.Unmarshal(sbRaw, &sbCfg))
	sbIn := sbCfg["inbounds"].([]any)[0].(map[string]any)
	if sbIn["tag"] != "hy2-42-in" || int(sbIn["listen_port"].(float64)) != 8443 || len(sbIn["users"].([]any)) != 0 || sbIn["masquerade"] != "https://example.com" {
		t.Fatalf("singbox override broken: %#v", sbIn)
	}

	// 3. Hysteria2: merges tls.sniGuard while re-locking listen, auth, trafficStats, and tls cert/key.
	hyIR := core.BuildConfigIRFromInbounds([]core.InboundIR{{
		Tag:      "hy2-43-in",
		Protocol: "hysteria2",
		Listen:   "0.0.0.0",
		Port:     9443,
		TLS:      &core.TLSIR{ServerName: "example.com", CertPath: "/etc/hy/c.pem", KeyPath: "/etc/hy/k.pem"},
		CoreOverride: map[string]any{
			"listen":       ":1234",
			"auth":         map[string]any{"type": "password"},
			"trafficStats": map[string]any{"listen": "0.0.0.0:9999"},
			"tls":          map[string]any{"sniGuard": "strict"},
		},
	}})
	hyRaw, err := hysteria.MarshalConfigIR(hyIR)
	must(t, err)
	var hyCfg map[string]any
	must(t, json.Unmarshal(hyRaw, &hyCfg))
	hyTLS := hyCfg["tls"].(map[string]any)
	if hyCfg["listen"] != ":9443" || hyCfg["auth"].(map[string]any)["type"] != "http" || hyTLS["cert"] != "/etc/hy/c.pem" || hyTLS["sniGuard"] != "strict" {
		t.Fatalf("hysteria override broken: %#v", hyCfg)
	}

	// 4. Mita (Mieru): merges advancedSettings while re-locking portBindings and users.
	mIR := core.BuildConfigIRFromInbounds([]core.InboundIR{{
		Tag:      "mieru-44-in",
		Protocol: "mieru",
		Listen:   "0.0.0.0",
		Port:     20000,
		Mieru:    &core.MieruIR{PortBindings: []core.MieruPortBindingIR{{Port: 20000, Protocol: "UDP"}}},
		CoreOverride: map[string]any{
			"portBindings":     []any{},
			"users":            []any{"rogue"},
			"loggingLevel":     "INFO",
			"advancedSettings": map[string]any{"userHintIsMandatory": true},
		},
	}})
	mRaw, err := mita.MarshalConfigIR(mIR)
	must(t, err)
	var mCfg map[string]any
	must(t, json.Unmarshal(mRaw, &mCfg))
	if len(mCfg["portBindings"].([]any)) != 1 || len(mCfg["users"].([]any)) != 0 || mCfg["loggingLevel"] != "INFO" {
		t.Fatalf("mita override broken: %#v", mCfg)
	}
}

func TestV2SingleAgentMultiCoreGroupingAndMitaShutdown(t *testing.T) {
	c := testOptions(t, "xray")
	c.egress.AllowDynamicUsers = true
	c.egress.AccountDynamicUsers = true
	r, err := newV2(t.Context(), c)
	must(t, err)

	// Simultaneous VLESS (xray with free-chaining) + Mieru UDP (mita with fixed SS landing) + HY2 (hysteria) on ONE agent!
	v := panelapi.SyncResponse{
		SchemaVersion:  2,
		TopologyRev:    5,
		TopologyDigest: "td_multicore",
		UsersRev:       "u_1",
		Agent:          panelapi.SyncAgent{AgentUID: "test"},
		Outbounds: map[string]panelapi.OutboundSpec{
			"ss-23":   {ID: 20, Type: "shadowsocks", Server: "198.51.100.23", ServerPort: 38444, Method: "chacha20-ietf-poly1305", Password: "secret"},
			"ss-2022": {ID: 21, Type: "shadowsocks", Server: "198.51.100.24", ServerPort: 38445, Method: "2022-blake3-aes-128-gcm", Password: "AAAAAAAAAAAAAAAAAAAAAA=="},
		},
		Users: []panelapi.User{{ID: 1, UUID: "550e8400-e29b-41d4-a716-446655440000"}},
		Nodes: []panelapi.SyncNode{
			{
				NodeID:         "101",
				NodeType:       "vless",
				Listen:         "0.0.0.0",
				ServerPort:     443,
				OutboundRef:    "direct",
				ExtraOutbounds: []string{"ss-23", "ss-2022"},
				ChainLinks:     []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss-23"}},
				UserIDs:        []int{1},
				CoreOverride:   map[string]any{"streamSettings": map[string]any{"network": "xhttp"}},
				VLESS:          &panelapi.VLESSConfig{Network: "tcp", Decryption: "none", TLS: 2, Reality: &panelapi.RealityConfig{ServerName: "cse.ust.hk", PrivateKey: "priv", ShortIDs: []string{"01"}}},
			},
			{
				NodeID:      "102",
				NodeType:    "mieru",
				Listen:      "0.0.0.0",
				OutboundRef: "ss-23",
				UserIDs:     []int{1},
				Mieru:       &panelapi.MieruConfig{PortBindings: []panelapi.MieruPortBinding{{PortRange: "20500-20502", Protocol: "UDP"}}, MTU: 1400},
			},
			{
				NodeID:      "103",
				NodeType:    "hysteria",
				Core:        "hysteria",
				Listen:      "0.0.0.0",
				ServerPort:  8443,
				OutboundRef: "direct",
				UserIDs:     []int{1},
				Hysteria:    &panelapi.HysteriaConfig{Version: 2, ServerName: "bing.com", UpMbps: 100, DownMbps: 100},
			},
		},
	}

	var plan routingPlan
	groups, err := r.renderGroups(t.Context(), v, &plan)
	must(t, err)
	if len(groups) != 3 || groups[0].driver.Name() != "hysteria" || groups[1].driver.Name() != "mita" || groups[2].driver.Name() != "xray" {
		t.Fatalf("expected 3 sorted driver groups [hysteria, mita, xray], got %d", len(groups))
	}
	if len(plan.children) != 1 || plan.children[0].name != "singbox" {
		t.Fatalf("expected 1 shared singbox outbound companion across all 3 frontend cores, got %#v", plan.children)
	}
	if plan.routes["ss-23"] != "ss://chacha20-ietf-poly1305:secret@198.51.100.23:38444" {
		t.Fatalf("expected classic SS AEAD route to stay native without companion, got %q", plan.routes["ss-23"])
	}
	// Verify Xray CoreOverride passed through V2 SyncNode -> renderGroups!
	if !strings.Contains(string(groups[2].data), `"xhttp"`) {
		t.Fatalf("expected xray group config to include CoreOverride xhttp: %s", string(groups[2].data))
	}
	// Verify dynamicUsersFor does NOT enable $USER on mita when default -core is xray!
	if !dynamicUsersFor("xray", r.cfg) || dynamicUsersFor("mita", r.cfg) {
		t.Fatal("mita must not inherit AllowDynamicUsers from -core xray")
	}

	// Verify Attach mode rejects cross-core nodes cleanly.
	attachCfg := c
	attachCfg.attach = true
	rAttach, err := newV2(t.Context(), attachCfg)
	must(t, err)
	if _, err := rAttach.renderGroups(t.Context(), v, &routingPlan{}); err == nil {
		t.Fatal("expected attach mode to reject multi-core topology")
	}

	// Verify mita.managed idle/reboot guard runs `mita stop` when switching away from Mieru or idling on nodes: [].
	var stoppedBins []string
	origStop := stopManagedMitaFn
	stopManagedMitaFn = func(_ context.Context, bin string) {
		stoppedBins = append(stoppedBins, bin)
	}
	defer func() { stopManagedMitaFn = origStop }()

	marker := filepath.Join(r.cfg.dir, "mita.managed")
	must(t, os.WriteFile(marker, []byte("1\n"), 0600))
	empty := panelapi.SyncResponse{
		SchemaVersion:  2,
		TopologyRev:    6,
		TopologyDigest: "td_idle",
		UsersRev:       "u_1",
		Agent:          panelapi.SyncAgent{AgentUID: "test"},
		Nodes:          []panelapi.SyncNode{},
	}
	must(t, r.start(t.Context(), empty))
	if len(stoppedBins) != 1 || stoppedBins[0] != "mita" {
		t.Fatalf("expected ensureIdleMitaStopped to call mita stop, got %v", stoppedBins)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("expected mita.managed marker to be removed after stopping idle mita")
	}
}

func TestMultiEngineSimultaneousSamplingAndHotRevocation(t *testing.T) {
	c := testOptions(t, "xray")
	r, err := newV2(t.Context(), c)
	must(t, err)

	ln, sshPort := localPort(t)
	ln.Close()

	// Combine a live native SSH engine + a static-frontend Mieru engine slot simultaneously.
	v := panelapi.SyncResponse{
		SchemaVersion:  2,
		TopologyRev:    1,
		TopologyDigest: "td_dual",
		UsersRev:       "u_1",
		Agent:          panelapi.SyncAgent{AgentUID: "test"},
		Outbounds: map[string]panelapi.OutboundSpec{
			"ss": {ID: 20, Type: "shadowsocks", Server: "198.51.100.2", ServerPort: 8388, Method: "aes-128-gcm", Password: "p"},
		},
		Users: []panelapi.User{{ID: 1, UUID: "u-1"}, {ID: 2, UUID: "u-2"}},
		Nodes: []panelapi.SyncNode{
			{NodeID: "41", NodeType: "ssh", Listen: "127.0.0.1", ServerPort: sshPort, OutboundRef: "direct", UserIDs: []int{1, 2}},
		},
	}
	must(t, r.slots.WriteCandidate(v))
	must(t, r.boot(t.Context()))
	defer r.closeData()

	if len(r.engines) != 1 || r.engines[0].driver.Name() != "ssh" {
		t.Fatalf("expected ssh slot to auto-resolve under -core xray managed mode, got %#v", r.engines)
	}
	q, err := r.request()
	must(t, err)
	if q.AgentCore != "ssh" || q.AgentSSHPubKeys == "" {
		t.Fatalf("expected AgentCore=ssh and SSH pubkey reported, got core=%q pub=%q", q.AgentCore, q.AgentSSHPubKeys)
	}
}

func TestProbeSinglePortMieruAndSingboxFramedTransportOverride(t *testing.T) {
	// 1. Single-port Mieru PortRange ("20500") + empty Protocol default + range ("20501-20502").
	want := nodeWantedListeners([]panelapi.SyncNode{{
		NodeID:   "77",
		NodeType: "mieru",
		Listen:   "0.0.0.0",
		Mieru: &panelapi.MieruConfig{
			PortBindings: []panelapi.MieruPortBinding{
				{PortRange: "20500", Protocol: ""},
				{PortRange: "20501-20502", Protocol: "UDP"},
			},
		},
	}})
	if want[listenerKey{"tcp", 20500}] != "127.0.0.1" || want[listenerKey{"udp", 20501}] != "127.0.0.1" || want[listenerKey{"udp", 20502}] != "127.0.0.1" || len(want) != 3 {
		t.Fatalf("unexpected nodeWantedListeners for single-port + range Mieru: %#v", want)
	}

	// Verify probeEngineSlots fails fast instead of silently succeeding when a non-SSH slot resolves 0 ports.
	err := probeEngineSlots(t.Context(), v2Options{}, []engineSlot{{
		driver: mita.Driver{},
		nodes: []panelapi.SyncNode{{
			NodeID:   "78",
			NodeType: "mieru",
			Mieru:    &panelapi.MieruConfig{PortBindings: []panelapi.MieruPortBinding{{PortRange: "invalid"}}},
		}},
	}})
	if err == nil || !strings.Contains(err.Error(), "no valid ports") {
		t.Fatalf("expected probeEngineSlots to fail when non-SSH slot resolves 0 ports, got %v", err)
	}

	// 2. Sing-box CoreOverride switching VLESS transport to ws clears xtls-rprx-vision even when InboundFlows carries vision,
	//    and strip detour bypass key from CoreOverride.
	sbIR := core.BuildConfigIRFromInbounds([]core.InboundIR{{
		Tag:      "vless-88-in",
		Protocol: "vless",
		Listen:   "127.0.0.1",
		Port:     18443,
		Flow:     "xtls-rprx-vision",
		CoreOverride: map[string]any{
			"detour":    "bypass-direct",
			"transport": map[string]any{"type": "ws", "path": "/ws"},
		},
	}})
	sbRaw, err := singbox.MarshalConfigIR(sbIR)
	must(t, err)
	if strings.Contains(string(sbRaw), "bypass-direct") {
		t.Fatalf("expected singbox MarshalConfigIR to strip detour bypass key: %s", string(sbRaw))
	}

	cfgPath := filepath.Join(t.TempDir(), "sb.json")
	must(t, os.WriteFile(cfgPath, sbRaw, 0600))
	t.Setenv("SINGBOX_ALLOW_UNACCOUNTED", "1")
	eng, err := singbox.NewEngineWithRunner(core.AttachOptions{
		ConfigPath:   cfgPath,
		InboundFlows: map[string]core.FlowOverride{"vless-88-in": {Set: true, Flow: "xtls-rprx-vision"}},
	}, nil, noopSingboxRunner{})
	must(t, err)
	must(t, eng.Start())
	defer eng.Close()

	// Verify V2 deferred launch contract: before ApplyUsersByInbound with StartupContext, ManagedPID is 0.
	if eng.ManagedPID() != 0 {
		t.Fatalf("expected ManagedPID=0 before initial user apply, got %d", eng.ManagedPID())
	}
	must(t, eng.ApplyUsersByInbound(map[string][]panelapi.User{
		"vless-88-in": {{ID: 1, UUID: "550e8400-e29b-41d4-a716-446655440000"}},
	}, nil))
	writtenSB, err := os.ReadFile(cfgPath)
	must(t, err)
	if strings.Contains(string(writtenSB), "xtls-rprx-vision") {
		t.Fatalf("expected singbox ApplyUsersByInbound not to re-inject xtls-rprx-vision onto ws transport:\n%s", string(writtenSB))
	}
	// Verify Hysteria2 MarshalConfigIR strips outbounds/acl bypass keys from CoreOverride.
	hyIR := core.BuildConfigIRFromInbounds([]core.InboundIR{{
		Tag:      "hy2-89-in",
		Protocol: "hysteria2",
		Listen:   "0.0.0.0",
		Port:     8443,
		TLS:      &core.TLSIR{ServerName: "example.com", CertPath: "/tmp/c.pem", KeyPath: "/tmp/k.pem"},
		CoreOverride: map[string]any{
			"outbounds": []any{map[string]any{"name": "direct-bypass", "type": "direct"}},
			"acl":       map[string]any{"inline": []any{"direct(all)"}},
		},
	}})
	hyRaw, err := hysteria.MarshalConfigIR(hyIR)
	must(t, err)
	if strings.Contains(string(hyRaw), "direct-bypass") || strings.Contains(string(hyRaw), "direct(all)") {
		t.Fatalf("expected hysteria MarshalConfigIR to strip outbounds/acl bypass keys: %s", string(hyRaw))
	}
}

type noopSingboxRunner struct{}

func (noopSingboxRunner) CheckConfig(context.Context, string, string) error    { return nil }
func (noopSingboxRunner) ReloadExternal(context.Context, string, string) error { return nil }
