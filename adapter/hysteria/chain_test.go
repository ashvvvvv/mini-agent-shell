package hysteria

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func TestParseHysteriaVersion(t *testing.T) {
	cases := []struct {
		out     string
		wantOK  bool
		maj     int
		min     int
		pat     int
		wantPre bool
	}{
		{"Hysteria 2\nVersion:\tv2.14.1\nOS: linux\n", true, 2, 14, 1, false},
		{"Version: app/v2.14.0\n", true, 2, 14, 0, false},
		{"Version: my-build/v2.14.0\n", true, 2, 14, 0, false},
		{"Version: v2.14.0+deb13-1\n", true, 2, 14, 0, false},
		{"Version: 2.13.9", true, 2, 13, 9, false},
		{"Version: v2.14.0-rc1", true, 2, 14, 0, true},
		{"Version:\tUnknown\n", false, 0, 0, 0, false},
		{"", false, 0, 0, 0, false},
	}
	for _, tc := range cases {
		maj, min, pat, _, pre, ok := parseHysteriaVersion(tc.out)
		if ok != tc.wantOK || (ok && (maj != tc.maj || min != tc.min || pat != tc.pat || pre != tc.wantPre)) {
			t.Fatalf("parseHysteriaVersion(%q) = (%d,%d,%d,pre=%v,%v), want (%d,%d,%d,pre=%v,%v)", tc.out, maj, min, pat, pre, ok, tc.maj, tc.min, tc.pat, tc.wantPre, tc.wantOK)
		}
	}
}

func TestInjectEgressRoutesExprACL(t *testing.T) {
	base := []byte(`{
		"listen": ":8443",
		"acl": {"inline": ["reject(10.0.0.0/8)", "direct(all)"]},
		"outbounds": [{"name": "mini-agent-shell-egress-ob-99", "type": "socks5", "socks5": {"addr": "127.0.0.1:1"}}]
	}`)
	ep := &core.EgressEndpoint{
		Host:              "127.0.0.1",
		Port:              10809,
		Username:          "sh_default",
		Password:          "secretpw",
		DefaultOutboundID: 20,
		Routes: []core.EgressRoute{
			{OutboundID: 22, Username: "rt_22"},
			{OutboundID: 21, Username: "rt_21"},
		},
	}
	out, err := injectEgressAndMetaIntoJSONConfig(base, "http://127.0.0.1:18080/auth", ep, core.HY2Tuning{})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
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
			Inline []string `json:"inline"`
			Rules  []struct {
				Legacy   string `json:"legacy"`
				Outbound string `json:"outbound"`
				Match    string `json:"match"`
			} `json:"rules"`
		} `json:"acl"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.ACL.Inline) != 0 {
		t.Fatalf("expected acl.inline removed when acl.rules is emitted, got %v", cfg.ACL.Inline)
	}
	if len(cfg.ACL.Rules) != 4 ||
		cfg.ACL.Rules[0].Legacy != "reject(10.0.0.0/8)" ||
		cfg.ACL.Rules[1].Outbound != "mini-agent-shell-egress-ob-21" || cfg.ACL.Rules[1].Match != `auth.id endsWith "@21"` ||
		cfg.ACL.Rules[2].Outbound != "mini-agent-shell-egress-ob-22" || cfg.ACL.Rules[2].Match != `auth.id endsWith "@22"` ||
		cfg.ACL.Rules[3].Outbound != "mini-agent-shell-egress" || cfg.ACL.Rules[3].Match != "" {
		t.Fatalf("unexpected acl.rules: %+v", cfg.ACL.Rules)
	}
	var names []string
	for _, ob := range cfg.Outbounds {
		names = append(names, ob.Name)
		if ob.Name == "mini-agent-shell-egress-ob-21" && (ob.Socks5.Username != "rt_21" || ob.Socks5.Password != "secretpw") {
			t.Fatalf("unexpected route outbound credentials: %+v", ob)
		}
	}
	if slices.Contains(names, "mini-agent-shell-egress-ob-99") {
		t.Fatalf("stale route outbound not pruned: %v", names)
	}
	for _, want := range []string{"mini-agent-shell-egress", "mini-agent-shell-egress-ob-21", "mini-agent-shell-egress-ob-22", "direct"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing outbound %q in %v", want, names)
		}
	}

	// Idempotent re-injection over shell-managed acl.rules preserves legacy reject once.
	out2, err := injectEgressAndMetaIntoJSONConfig(out, "http://127.0.0.1:18080/auth", ep, core.HY2Tuning{})
	if err != nil {
		t.Fatalf("re-inject failed: %v", err)
	}
	if string(out2) != string(out) {
		t.Fatalf("re-injection was not idempotent:\nwant:\n%s\ngot:\n%s", out, out2)
	}

	// Switching back to non-chain mode removes acl.rules and restores acl.inline.
	epNoRoutes := *ep
	epNoRoutes.Routes = nil
	outInline, err := injectEgressAndMetaIntoJSONConfig(out2, "http://127.0.0.1:18080/auth", &epNoRoutes, core.HY2Tuning{})
	if err != nil {
		t.Fatalf("downgrade to inline ACL failed: %v", err)
	}
	cfg.ACL.Inline, cfg.ACL.Rules = nil, nil
	if err := json.Unmarshal(outInline, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.ACL.Rules) != 0 || !slices.Equal(cfg.ACL.Inline, []string{"reject(10.0.0.0/8)", "mini-agent-shell-egress(all)"}) {
		t.Fatalf("unexpected downgraded ACL: %+v", cfg.ACL)
	}

	// User-authored acl.rules must still be rejected.
	userACL := []byte(`{"listen":":8443","acl":{"rules":[{"outbound":"warp","match":"dst.port == 443"}]}}`)
	if _, err := injectEgressAndMetaIntoJSONConfig(userACL, "http://127.0.0.1:18080/auth", ep, core.HY2Tuning{}); err == nil {
		t.Fatal("expected user-authored acl.rules to be rejected")
	}
}

func TestHysteriaStartRejectsOldVersionOrAttachForChains(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listen":":8443","auth":{"type":"http","http":{"url":"http://127.0.0.1:18080/auth"}},"trafficStats":{"listen":"127.0.0.1:9999","secret":"s"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	ep := &core.EgressEndpoint{
		Host:     "127.0.0.1",
		Port:     10809,
		Username: "sh_def",
		Password: "pw",
		Routes:   []core.EgressRoute{{OutboundID: 21, Username: "rt_21"}},
	}
	// Attach mode must reject chain routes.
	attachEng, err := NewEngine(core.AttachOptions{ConfigPath: cfgPath, EgressProxy: ep}, core.NewTrafficHook(core.NewUserManager(0)))
	if err != nil {
		t.Fatal(err)
	}
	if err := attachEng.Start(); err == nil || !strings.Contains(err.Error(), "managed JSON config") {
		t.Fatalf("expected managed-mode error, got %v", err)
	}

	// Managed mode with hysteria < v2.14.0 must fail with ErrUnsupportedChainVersion.
	orig := checkHysteriaVersionFn
	t.Cleanup(func() { checkHysteriaVersionFn = orig })
	checkHysteriaVersionFn = func(context.Context, string, int, int) error {
		return fmt.Errorf("%w (got v2.13.0)", ErrUnsupportedChainVersion)
	}
	managedEng, err := NewEngine(core.AttachOptions{
		ConfigPath:  cfgPath,
		BinaryPath:  "hysteria",
		ManagedArgs: []string{"server", "-c", cfgPath},
		EgressProxy: ep,
	}, core.NewTrafficHook(core.NewUserManager(0)))
	if err != nil {
		t.Fatal(err)
	}
	if err := managedEng.Start(); !errors.Is(err, ErrUnsupportedChainVersion) {
		t.Fatalf("expected ErrUnsupportedChainVersion, got %v", err)
	}

	// -exec-start without explicit -core-bin must be rejected instead of probing $PATH.
	execEng, err := NewEngine(core.AttachOptions{
		ConfigPath:  cfgPath,
		ExecStart:   "/opt/hysteria/hysteria server -c " + cfgPath,
		EgressProxy: ep,
	}, core.NewTrafficHook(core.NewUserManager(0)))
	if err != nil {
		t.Fatal(err)
	}
	if err := execEng.Start(); err == nil || !strings.Contains(err.Error(), "-core-bin") {
		t.Fatalf("expected -core-bin requirement error, got %v", err)
	}

	// Canceled/timed-out context must surface ctx.Err() directly, not ErrUnsupportedChainVersion.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := requireMinVersion(canceled, "nonexistent-hysteria-bin", 2, 14); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestHysteriaChainAuthKickAndTaggedMetrics(t *testing.T) {
	// Minimal mock trafficStats HTTP server supporting GET /traffic, GET /online, POST /kick.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var kicked [][]string
	trafficBody := `{}`
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				req := string(buf[:n])
				mu.Lock()
				body := `{}`
				if strings.HasPrefix(req, "GET /traffic") {
					body = trafficBody
				} else if strings.HasPrefix(req, "POST /kick") {
					if _, payload, ok := strings.Cut(req, "\r\n\r\n"); ok {
						var ids []string
						if json.Unmarshal([]byte(strings.TrimSpace(payload)), &ids) == nil {
							kicked = append(kicked, ids)
						}
					}
					body = `{}`
				}
				mu.Unlock()
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()

	um := core.NewUserManager(0)
	hook := core.NewTrafficHook(um)
	authSrv, err := startAuthServerWithChains("127.0.0.1:0", "/auth", hook, "hy-in", true)
	if err != nil {
		t.Fatal(err)
	}
	defer authSrv.Close()

	eng, err := NewEngine(core.AttachOptions{
		InboundTag: "hy-in",
		EgressProxy: &core.EgressEndpoint{
			Host:              "127.0.0.1",
			Port:              10809,
			Username:          "sh_def",
			Password:          "pw",
			DefaultOutboundID: 20,
			Routes:            []core.EgressRoute{{OutboundID: 21, Username: "rt_21"}, {OutboundID: 0, Username: "rt_0"}},
		},
	}, hook)
	if err != nil {
		t.Fatal(err)
	}
	eng.authSrv = authSrv
	eng.statsAddr = ln.Addr().String()
	eng.reconciled = true

	chain21 := panelapi.ChainUUID("base-uuid-1", 21)
	initial := map[string][]panelapi.User{
		"hy-in": {
			{ID: 7, UUID: "base-uuid-1", Name: "alice", OutboundID: 20, OutboundRef: "main"},
			{ID: -101, BaseID: 7, UUID: chain21, Password: chain21, OutboundID: 21, OutboundRef: "ss"},
			{ID: -102, BaseID: 7, UUID: "free-uuid-1", Password: "free-uuid-1", OutboundID: 0, OutboundRef: "direct"},
			{ID: -1, UUID: "relay-uuid", Password: "relay-uuid", Name: "__relay__"},
			{ID: 8, UUID: "other-uuid", Name: "bob", OutboundID: 20, OutboundRef: "main"},
		},
	}
	if err := um.ApplyEngineByInbound(eng, initial); err != nil {
		t.Fatal(err)
	}

	assertAuth := func(cred, want string) {
		t.Helper()
		if got := authSrv.authenticate([]byte(fmt.Sprintf(`{"auth":%q}`, cred))); got != want {
			t.Fatalf("auth(%q) = %s, want %s", cred, got, want)
		}
	}
	assertAuth("base-uuid-1", `{"ok":true,"id":"7"}`)
	assertAuth(chain21, `{"ok":true,"id":"7@21"}`)
	assertAuth("alice:"+chain21, `{"ok":true,"id":"7@21"}`)
	assertAuth("bob:"+chain21, `{"ok":false}`)
	assertAuth("free-uuid-1", `{"ok":true,"id":"7@0"}`)
	assertAuth("relay-uuid", `{"ok":true,"id":"__relay__"}`)

	// Remove only the @21 chain link: only "7@21" should be kicked; "7" stays active.
	afterDrop := map[string][]panelapi.User{
		"hy-in": {
			initial["hy-in"][0],
			initial["hy-in"][2],
			initial["hy-in"][3],
			initial["hy-in"][4],
		},
	}
	if err := um.ApplyEngineByInbound(eng, afterDrop); err != nil {
		t.Fatal(err)
	}
	assertAuth(chain21, `{"ok":false}`)
	assertAuth("base-uuid-1", `{"ok":true,"id":"7"}`)

	mu.Lock()
	if len(kicked) != 1 || !slices.Equal(kicked[0], []string{"7@21"}) {
		t.Fatalf("expected kick only [7@21], got %v", kicked)
	}
	kicked = nil
	mu.Unlock()

	// Rotate user 7's base UUID and free-uuid-1 (same authID "7" and "7@0"): old kicked, new accepted.
	afterRotate := map[string][]panelapi.User{
		"hy-in": {
			{ID: 7, UUID: "base-uuid-2", Name: "alice", OutboundID: 20, OutboundRef: "main"},
			{ID: -202, BaseID: 7, UUID: "free-uuid-2", Password: "free-uuid-2", OutboundID: 0, OutboundRef: "direct"},
			initial["hy-in"][3],
			initial["hy-in"][4],
		},
	}
	if err := um.ApplyEngineByInbound(eng, afterRotate); err != nil {
		t.Fatal(err)
	}
	assertAuth("base-uuid-1", `{"ok":false}`)
	assertAuth("free-uuid-1", `{"ok":false}`)
	assertAuth("base-uuid-2", `{"ok":true,"id":"7"}`)
	assertAuth("free-uuid-2", `{"ok":true,"id":"7@0"}`)
	mu.Lock()
	if len(kicked) != 1 || !slices.Equal(kicked[0], []string{"7", "7@0"}) {
		t.Fatalf("expected rotation kick [7 7@0], got %v", kicked)
	}
	// Verify PollStats splits traffic by outbound ID.
	trafficBody = `{"7":{"rx":10,"tx":20},"7@21":{"rx":30,"tx":40},"7@0":{"rx":5,"tx":6},"__relay__":{"rx":99,"tx":99}}`
	mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := eng.PollStats(ctx); err != nil {
		t.Fatal(err)
	}
	snap := hook.Snapshot(false)
	if snap["hy-in@20"]["7"] != [2]int64{10, 20} ||
		snap["hy-in@21"]["7"] != [2]int64{30, 40} ||
		snap["hy-in"]["7"] != [2]int64{5, 6} ||
		snap["hy-in"]["__relay__"] != [2]int64{99, 99} {
		t.Fatalf("unexpected tagged metrics snapshot: %+v", snap)
	}
}
