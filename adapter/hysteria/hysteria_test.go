package hysteria

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type mockHysteriaStatsServer struct {
	ln          net.Listener
	mu          sync.Mutex
	secret      string
	trafficBody string
	kickStatus  int
	kicked      [][]string
}

func startMockHysteriaStatsServer(t *testing.T, secret, initialTraffic string) *mockHysteriaStatsServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mockHysteriaStatsServer{
		ln:          ln,
		secret:      secret,
		trafficBody: initialTraffic,
		kickStatus:  200,
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockHysteriaStatsServer) Addr() string { return s.ln.Addr().String() }

func (s *mockHysteriaStatsServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			br := bufio.NewReader(conn)
			reqLine, err := br.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(strings.TrimSpace(reqLine))
			if len(fields) < 2 {
				return
			}
			method, path := fields[0], fields[1]
			authOK := false
			contentLen := 0
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				trimmed := strings.TrimSpace(line)
				if trimmed == "" {
					break
				}
				k, v, ok := strings.Cut(trimmed, ":")
				if !ok {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "authorization":
					if strings.TrimSpace(v) == s.secret {
						authOK = true
					}
				case "content-length":
					contentLen, _ = strconv.Atoi(strings.TrimSpace(v))
				}
			}
			var body []byte
			if contentLen > 0 {
				body = make([]byte, contentLen)
				_, _ = io.ReadFull(br, body)
			}
			if !authOK {
				_, _ = conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				return
			}
			switch {
			case method == "GET" && path == "/traffic":
				s.mu.Lock()
				respBody := s.trafficBody
				s.mu.Unlock()
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(respBody), respBody)
				_, _ = conn.Write([]byte(resp))
			case method == "POST" && path == "/kick":
				s.mu.Lock()
				code := s.kickStatus
				if code == 200 {
					var ids []string
					_ = json.Unmarshal(body, &ids)
					s.kicked = append(s.kicked, ids)
				}
				s.mu.Unlock()
				if code != 200 {
					_, _ = conn.Write([]byte(fmt.Sprintf("HTTP/1.1 %d Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code)))
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			default:
				_, _ = conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}
		}(c)
	}
}

func TestHysteriaAuthNegativeCasesKeepAliveKickRetryAndMetrics(t *testing.T) {
	mock := startMockHysteriaStatsServer(t, "hy2_secret_token", `{"301":{"tx":500000,"rx":200000}}`)

	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yamlContent := fmt.Sprintf(`listen: :443
# Hysteria2 server config
auth:
  type: http
  http:
    url: "http://127.0.0.1:0/auth" # ephemeral port for test
trafficStats:
  listen: %s
  secret: 'hy2_secret_token'
`, mock.Addr())
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngine(core.AttachOptions{
		ConfigPath: yamlPath,
		InboundTag: "hy2-in",
	}, hook)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	u301 := panelapi.User{ID: 301, UUID: "uuid-hy2-301", Name: "alice", SpeedLimit: 100}
	u302 := panelapi.User{ID: 302, UUID: "uuid-hy2-302", Name: "bob", SpeedLimit: 100}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u301, u302}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}

	// 1. Test persistent HTTP/1.1 keep-alive auth requests including C-01 negative tests!
	authAddr := strings.TrimPrefix(engine.AuthURL(), "http://")
	authAddr = strings.TrimSuffix(authAddr, "/auth")
	conn, err := net.Dial("tcp", authAddr)
	if err != nil {
		t.Fatalf("dial auth callback: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	sendAuth := func(authStr string) (bool, string) {
		body := fmt.Sprintf(`{"addr":"1.2.3.4:5555","auth":%q,"tx":1000}`, authStr)
		req := fmt.Sprintf("POST /auth HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", authAddr, len(body), body)
		if _, err := conn.Write([]byte(req)); err != nil {
			t.Fatal(err)
		}
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("auth status=%q err=%v", statusLine, err)
		}
		cl := 0
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(line) == "" {
				break
			}
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "content-length") {
				cl, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
		rb := make([]byte, cl)
		if _, err := io.ReadFull(br, rb); err != nil {
			t.Fatal(err)
		}
		var out struct {
			OK bool   `json:"ok"`
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rb, &out); err != nil {
			t.Fatalf("unmarshal auth resp %q: %v", rb, err)
		}
		return out.OK, out.ID
	}

	// C-01 NEGATIVE TESTS: numeric ID, display Name, wrong password, and cross-user spoof MUST ALL FAIL!
	for _, badCred := range []string{
		"",
		"301",               // predictable numeric user ID!
		"alice",             // display username!
		"301:alice",         // ID + display username!
		"alice:301",         // display username + numeric ID!
		"alice:wrongpass",   // wrong secret!
		"302:uuid-hy2-301",  // cross-user label mismatch!
		"bob:uuid-hy2-301",  // cross-user label mismatch!
		"invalid-uuid",
	} {
		if ok, id := sendAuth(badCred); ok {
			t.Fatalf("SECURITY FAILURE (C-01): auth(%q) unexpectedly succeeded as id=%q", badCred, id)
		}
	}

	// Genuine secret credentials MUST succeed.
	if ok, id := sendAuth("uuid-hy2-301"); !ok || id != "301" {
		t.Fatalf("active uuid auth = (%v, %q), want (true, \"301\")", ok, id)
	}
	if ok, id := sendAuth("alice:uuid-hy2-301"); !ok || id != "301" {
		t.Fatalf("matching label:uuid auth = (%v, %q), want (true, \"301\")", ok, id)
	}

	// 2. Baseline seeding + delta + restart reset.
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats baseline: %v", err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 delta for historical baseline, got %v", snap)
	}

	mock.mu.Lock()
	mock.trafficBody = `{"301":{"tx":503000,"rx":201500}}`
	mock.mu.Unlock()
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats delta: %v", err)
	}
	d1 := hook.SnapshotDelta()
	if got := d1["hy2-in"]["301"]; got != [2]int64{1500, 3000} {
		t.Fatalf("d1[hy2-in][301] = %v, want [1500 3000]", got)
	}
	hook.CommitSnapshot(d1)

	mock.mu.Lock()
	mock.trafficBody = `{"301":{"tx":800,"rx":400}}`
	mock.mu.Unlock()
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats restart: %v", err)
	}
	d2 := hook.SnapshotDelta()
	if got := d2["hy2-in"]["301"]; got != [2]int64{400, 800} {
		t.Fatalf("d2[hy2-in][301] after restart = %v, want [400 800]", got)
	}

	// 3. H-01 FAULT INJECTION: Simulate POST /kick failing with HTTP 500 when user 301 is deleted!
	mock.mu.Lock()
	mock.kickStatus = 500
	mock.mu.Unlock()

	if err := userMgr.ApplyEngine(engine, []panelapi.User{u302}); err != nil {
		t.Fatal(err)
	}
	// Auth must STILL reject 301 immediately even though /kick failed!
	if ok, _ := sendAuth("uuid-hy2-301"); ok {
		t.Fatal("expected deleted user 301 to be rejected immediately by auth callback")
	}
	mock.mu.Lock()
	if len(mock.kicked) != 0 {
		t.Fatalf("expected 0 successful kicks during 500 outage, got %v", mock.kicked)
	}
	// Now recover /kick to 200 OK.
	mock.kickStatus = 200
	mock.mu.Unlock()

	// Next sync has NO new user changes (u302 unchanged), yet pendingKick MUST retry and succeed!
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u302}); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	gotKicked := append([][]string(nil), mock.kicked...)
	mock.mu.Unlock()
	if len(gotKicked) != 1 || len(gotKicked[0]) != 1 || gotKicked[0][0] != "301" {
		t.Fatalf("expected pendingKick retry to kick [[\"301\"]], got %v", gotKicked)
	}

	// Subsequent sync must NOT re-kick already-drained user 301.
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u302}); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	kickCountAfter := len(mock.kicked)
	mock.mu.Unlock()
	if kickCountAfter != 1 {
		t.Fatalf("expected pendingKick to drain after success, got %d total kicks", kickCountAfter)
	}
}

func TestHysteriaStartValidationFailures(t *testing.T) {
	mock := startMockHysteriaStatsServer(t, "good_secret", `{}`)
	dir := t.TempDir()

	// 1. H-03: Host config using static password auth MUST fail Start()!
	staticYAML := filepath.Join(dir, "static.yaml")
	if err := os.WriteFile(staticYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: password
  password: static-password
trafficStats:
  listen: %s
  secret: good_secret
`, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	eng1, _ := NewEngine(core.AttachOptions{ConfigPath: staticYAML}, core.NewTrafficHook(core.NewUserManager(0)))
	if err := eng1.Start(); err == nil || !strings.Contains(err.Error(), "auth.type=http") {
		t.Fatalf("H-03: expected Start() to reject static password auth config, got %v", err)
	}

	// 2. H-05: Wrong trafficStats secret (401) MUST fail Start()!
	badSecretYAML := filepath.Join(dir, "badsecret.yaml")
	if err := os.WriteFile(badSecretYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://127.0.0.1:0/auth
trafficStats:
  listen: %s
  secret: wrong_secret
`, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	eng2, _ := NewEngine(core.AttachOptions{ConfigPath: badSecretYAML}, core.NewTrafficHook(core.NewUserManager(0)))
	if err := eng2.Start(); err == nil || !strings.Contains(err.Error(), "trafficStats API") {
		t.Fatalf("H-05: expected Start() to fail when trafficStats returns 401, got %v", err)
	}

	// 3. M-03: -egress-user-passthrough MUST fail explicitly (Capabilities.UserRateLimit == false)!
	if NewDriver().Capabilities().UserRateLimit {
		t.Fatal("M-03: hysteria driver Capabilities().UserRateLimit must be false")
	}
	eng3, _ := NewEngine(core.AttachOptions{
		ConfigPath: badSecretYAML,
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            10809,
			UserPassthrough: true,
		},
	}, core.NewTrafficHook(core.NewUserManager(0)))
	if err := eng3.Start(); err == nil || !strings.Contains(err.Error(), "does not support -egress-user-passthrough") {
		t.Fatalf("M-03: expected Start() to reject UserPassthrough, got %v", err)
	}

	// 4. M-04: Attach YAML with EgressProxy NOT configured in YAML MUST fail explicitly!
	goodYAML := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(goodYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://127.0.0.1:0/auth
trafficStats:
  listen: %s
  secret: good_secret
`, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	eng4, _ := NewEngine(core.AttachOptions{
		ConfigPath: goodYAML,
		EgressProxy: &core.EgressEndpoint{
			Host:     "127.0.0.1",
			Port:     10809,
			Username: "sh_u",
			Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := eng4.Start(); err == nil || !strings.Contains(err.Error(), "cannot hot-inject local socks5 egress") {
		t.Fatalf("M-04: expected Start() to fail when YAML Attach lacks matching socks5 outbound, got %v", err)
	}
}

func TestMarshalHysteriaConfigIRAndSafeACLPreservingInjection(t *testing.T) {
	cfg := panelapi.NodeConfig{
		Protocol:              "hysteria",
		Version:               2,
		ListenIP:              "0.0.0.0",
		ServerPort:            8443,
		ServerName:            "hy2.example.com",
		UpMbps:                100,
		DownMbps:              200,
		IgnoreClientBandwidth: true,
		Obfs:                  "salamander",
		ObfsPassword:          "obfs-secret",
	}
	outPath := filepath.Join(t.TempDir(), "hysteria.json")
	ir, err := core.BuildSingleNodeIR(cfg, core.XboardGenerateOptions{Out: outPath})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR: %v", err)
	}
	raw, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatalf("MarshalConfig: %v", err)
	}

	// Add existing security reject ACL rules & custom outbound before injection (H-04).
	var base map[string]any
	if err := json.Unmarshal(raw, &base); err != nil {
		t.Fatal(err)
	}
	base["outbounds"] = []map[string]any{
		{"name": "warp", "type": "socks5", "socks5": map[string]any{"addr": "127.0.0.1:40000"}},
		{"name": "direct", "type": "direct"},
	}
	base["acl"] = map[string]any{
		"inline": []string{
			"reject(10.0.0.0/8)",
			"reject(192.168.0.0/16)",
			"warp(suffix:openai.com)",
			"direct(all)",
		},
	}
	baseBytes, _ := json.Marshal(base)

	injected, err := injectEgressAndMetaIntoJSONConfig(baseBytes, "http://127.0.0.1:19999/auth", &core.EgressEndpoint{
		Host:     "127.0.0.1",
		Port:     10809,
		Username: "sh_u",
		Password: "sh_p",
	}, core.HY2Tuning{Enabled: true, UpMbps: 300, DownMbps: 500})
	if err != nil {
		t.Fatal(err)
	}
	var inj map[string]any
	if err := json.Unmarshal(injected, &inj); err != nil {
		t.Fatal(err)
	}

	// Verify existing `warp` + `direct` outbounds were preserved alongside `mini-agent-shell-egress`.
	outs := inj["outbounds"].([]any)
	if len(outs) != 3 {
		t.Fatalf("expected 3 outbounds (warp + direct + mini-agent-shell-egress), got %#v", outs)
	}

	// H-04: Existing reject rules and custom routing rules MUST stay strictly BEFORE mini-agent-shell-egress(all)!
	acl := inj["acl"].(map[string]any)["inline"].([]any)
	wantACL := []string{
		"reject(10.0.0.0/8)",
		"reject(192.168.0.0/16)",
		"warp(suffix:openai.com)",
		egressOutboundName + "(all)",
	}
	if len(acl) != len(wantACL) {
		t.Fatalf("acl = %#v, want %#v", acl, wantACL)
	}
	for i, want := range wantACL {
		if acl[i] != want {
			t.Fatalf("acl[%d] = %v, want %q (full=%#v)", i, acl[i], want, acl)
		}
	}

	// H-04: External acl.file MUST refuse automatic overwrite!
	base["acl"] = map[string]any{"file": "/etc/hysteria/acl.txt"}
	fileACLBytes, _ := json.Marshal(base)
	if _, err := injectEgressAndMetaIntoJSONConfig(fileACLBytes, "http://127.0.0.1:19999/auth", &core.EgressEndpoint{
		Host: "127.0.0.1", Port: 10809,
	}, core.HY2Tuning{}); err == nil || !strings.Contains(err.Error(), "acl.file") {
		t.Fatalf("expected error refusing to clobber external acl.file, got %v", err)
	}
}
