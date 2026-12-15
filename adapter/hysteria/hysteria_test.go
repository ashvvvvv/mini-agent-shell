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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func TestAttachReusesStaticSocksCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{"outbounds":[{"name":"loop","type":"socks5","socks5":{"addr":"127.0.0.1:11800","username":"front","password":"shared"}}]}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	addr, user, pass, err := AttachedEgress(path, "")
	if err != nil || addr != "127.0.0.1:11800" || user != "front" || pass != "shared" {
		t.Fatal(addr, user, err)
	}
	if _, _, _, err = AttachedEgress(path, "127.0.0.1:11801"); err == nil {
		t.Fatal("ignored configured listener")
	}
}

func reserveFreeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type mockHysteriaStatsServer struct {
	ln          net.Listener
	mu          sync.Mutex
	secret      string
	trafficBody string
	onlineBody  string
	kickStatus  int
	kicked      [][]string
	kickEntered chan struct{}
	kickGate    chan struct{}
	onRequest   func() int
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
		onlineBody:  "{}",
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
			s.mu.Lock()
			onRequest := s.onRequest
			s.mu.Unlock()
			if onRequest != nil {
				if status := onRequest(); status != 0 {
					_, _ = conn.Write([]byte(fmt.Sprintf("HTTP/1.1 %d Retry\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status)))
					return
				}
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
			case method == "GET" && path == "/online":
				s.mu.Lock()
				respBody := s.onlineBody
				s.mu.Unlock()
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(respBody), respBody)
				_, _ = conn.Write([]byte(resp))
			case method == "POST" && path == "/kick":
				s.mu.Lock()
				entered := s.kickEntered
				gate := s.kickGate
				s.mu.Unlock()
				if entered != nil {
					select {
					case entered <- struct{}{}:
					default:
					}
				}
				if gate != nil {
					<-gate
				}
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
	authAddrCfg := reserveFreeLocalAddr(t)

	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yamlContent := fmt.Sprintf(`listen: :443
# Hysteria2 server config
auth:
  type: http
  http:
    url: "http://%s/auth" # concrete fixed port required in attach mode
trafficStats:
  listen: %s
  secret: 'hy2_secret_token'
`, authAddrCfg, mock.Addr())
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
		body := fmt.Sprintf(`{"addr":"198.51.100.14:5555","auth":%q,"tx":1000}`, authStr)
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
		"301",              // predictable numeric user ID!
		"alice",            // display username!
		"301:alice",        // ID + display username!
		"alice:301",        // display username + numeric ID!
		"alice:wrongpass",  // wrong secret!
		"302:uuid-hy2-301", // cross-user label mismatch!
		"bob:uuid-hy2-301", // cross-user label mismatch!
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
	authAddr2 := reserveFreeLocalAddr(t)
	badSecretYAML := filepath.Join(dir, "badsecret.yaml")
	if err := os.WriteFile(badSecretYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: wrong_secret
`, authAddr2, mock.Addr())), 0o600); err != nil {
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

	// 4. M-03: Attach YAML with EgressProxy NOT configured in YAML MUST fail explicitly!
	authAddr4 := reserveFreeLocalAddr(t)
	goodYAML := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(goodYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
`, authAddr4, mock.Addr())), 0o600); err != nil {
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
		t.Fatalf("M-03: expected Start() to fail when YAML Attach lacks matching socks5 outbound, got %v", err)
	}

	// 5. M-03: Attach Mode with port :0 in auth.http.url MUST fail!
	zeroPortYAML := filepath.Join(dir, "zero_port.yaml")
	if err := os.WriteFile(zeroPortYAML, []byte(fmt.Sprintf(`listen: :443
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
	engZero, _ := NewEngine(core.AttachOptions{ConfigPath: zeroPortYAML}, core.NewTrafficHook(core.NewUserManager(0)))
	if err := engZero.Start(); err == nil || !strings.Contains(err.Error(), "port 0 is forbidden") {
		t.Fatalf("M-03: expected Attach Mode with :0 auth.http.url to fail, got %v", err)
	}

	// 6. M-03: Attach Mode with ONLY -core-api (no -config, no HYSTERIA_TRUST_EXTERNAL_AUTH=1) MUST fail!
	t.Setenv("HYSTERIA_TRUST_EXTERNAL_AUTH", "")
	engNoCfg, _ := NewEngine(core.AttachOptions{APIAddr: mock.Addr()}, core.NewTrafficHook(core.NewUserManager(0)))
	if err := engNoCfg.Start(); err == nil || !strings.Contains(err.Error(), "requires -config") {
		t.Fatalf("M-03: expected Attach Mode without -config to fail by default, got %v", err)
	}

	// 7. M-03: Attach Mode with matching SOCKS5 addr but wrong credentials MUST fail!
	authAddr7 := reserveFreeLocalAddr(t)
	badCredsYAML := filepath.Join(dir, "bad_creds.yaml")
	if err := os.WriteFile(badCredsYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: wrong_password
acl:
  inline:
    - shell-egress(all)
`, authAddr7, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engBadCreds, _ := NewEngine(core.AttachOptions{
		ConfigPath: badCredsYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engBadCreds.Start(); err == nil || !strings.Contains(err.Error(), "mismatched username/password") {
		t.Fatalf("M-03: expected Attach Mode with wrong socks5 password to fail, got %v", err)
	}

	// 8. M-03: Attach Mode with matching SOCKS5 outbound at index 1 (behind direct) and NO ACL MUST fail!
	authAddr8 := reserveFreeLocalAddr(t)
	unroutedYAML := filepath.Join(dir, "unrouted_socks.yaml")
	if err := os.WriteFile(unroutedYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: direct
    type: direct
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: sh_p
`, authAddr8, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engUnrouted, _ := NewEngine(core.AttachOptions{
		ConfigPath: unroutedYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engUnrouted.Start(); err == nil || !strings.Contains(err.Error(), "without an acl.inline") {
		t.Fatalf("M-03: expected Attach Mode with unrouted socks5 outbound to fail, got %v", err)
	}

	// 9. M-03: Attach Mode with matching SOCKS5 outbound + creds + acl.inline shell-egress(all) MUST SUCCEED!
	authAddr9 := reserveFreeLocalAddr(t)
	verifiedYAML := filepath.Join(dir, "verified_socks.yaml")
	if err := os.WriteFile(verifiedYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: direct
    type: direct
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: sh_p
acl:
  inline:
    - reject(10.0.0.0/8)
    - shell-egress(all)
`, authAddr9, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engVerified, _ := NewEngine(core.AttachOptions{
		ConfigPath: verifiedYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engVerified.Start(); err != nil {
		t.Fatalf("M-03: expected verified Attach Mode socks5+ACL config to succeed, got %v", err)
	}
	_ = engVerified.Close()

	// 10. Valid YAML flow sequence (`acl.inline: [...]`) and readable `acl.file`
	//     containing `shell-egress(all)` MUST succeed without false rejection.
	authAddr10 := reserveFreeLocalAddr(t)
	flowYAML := filepath.Join(dir, "flow_acl.yaml")
	if err := os.WriteFile(flowYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: direct
    type: direct
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: sh_p
acl:
  inline: ["reject(10.0.0.0/8)", "shell-egress(all)"]
`, authAddr10, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engFlow, _ := NewEngine(core.AttachOptions{
		ConfigPath: flowYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engFlow.Start(); err != nil {
		t.Fatalf("expected valid flow-sequence acl.inline YAML to succeed, got %v", err)
	}
	_ = engFlow.Close()

	authAddr11 := reserveFreeLocalAddr(t)
	aclTxtPath := filepath.Join(dir, "custom_acl.txt")
	if err := os.WriteFile(aclTxtPath, []byte("# reject lan\nreject(10.0.0.0/8)\nshell-egress(all)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aclFileYAML := filepath.Join(dir, "acl_file.yaml")
	if err := os.WriteFile(aclFileYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: direct
    type: direct
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: sh_p
acl:
  file: custom_acl.txt
`, authAddr11, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engACLFile, _ := NewEngine(core.AttachOptions{
		ConfigPath: aclFileYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engACLFile.Start(); err != nil {
		t.Fatalf("expected Attach Mode with valid acl.file routing to shell-egress(all) to succeed, got %v", err)
	}
	_ = engACLFile.Close()

	// 11. M-01: Any preceding catch-all `<other>(all)` rule (e.g. `warp(all)`)
	//     before `shell-egress(all)` MUST fail verification because traffic
	//     would never reach the local SOCKS5 egress hub!
	authAddr12 := reserveFreeLocalAddr(t)
	shadowedYAML := filepath.Join(dir, "shadowed_acl.yaml")
	if err := os.WriteFile(shadowedYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: direct
    type: direct
  - name: warp
    type: socks5
    socks5:
      addr: 127.0.0.1:40000
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: sh_p
acl:
  inline:
    - warp(all)
    - shell-egress(all)
`, authAddr12, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engShadowed, _ := NewEngine(core.AttachOptions{
		ConfigPath: shadowedYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engShadowed.Start(); err == nil || !strings.Contains(err.Error(), "precedes or overrides") {
		t.Fatalf("M-01 VIOLATION: expected warp(all) preceding shell-egress(all) to fail, got %v", err)
	}

	// 12. Hysteria v2.14+ expr `acl.rules` / `acl.rulesFile` MUST NOT falsely
	//     report verified egress even if shell-egress is outbounds[0].
	authAddr13 := reserveFreeLocalAddr(t)
	exprACLYAML := filepath.Join(dir, "expr_acl.yaml")
	if err := os.WriteFile(exprACLYAML, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: good_secret
outbounds:
  - name: shell-egress
    type: socks5
    socks5:
      addr: 127.0.0.1:10809
      username: sh_u
      password: sh_p
acl:
  rules:
    - direct(all)
`, authAddr13, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}
	engExprACL, _ := NewEngine(core.AttachOptions{
		ConfigPath: exprACLYAML,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
	}, core.NewTrafficHook(core.NewUserManager(500)))
	if err := engExprACL.Start(); err == nil || !strings.Contains(err.Error(), "acl.rules") {
		t.Fatalf("expected Hysteria v2.14+ acl.rules to refuse static egress verification, got %v", err)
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
			"warp(suffix:board.example.com)",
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
		"warp(suffix:board.example.com)",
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

	// H-04: External acl.file and v2.14+ acl.rulesFile MUST refuse automatic overwrite!
	base["acl"] = map[string]any{"file": "/etc/hysteria/acl.txt"}
	fileACLBytes, _ := json.Marshal(base)
	if _, err := injectEgressAndMetaIntoJSONConfig(fileACLBytes, "http://127.0.0.1:19999/auth", &core.EgressEndpoint{
		Host: "127.0.0.1", Port: 10809,
	}, core.HY2Tuning{}); err == nil || !strings.Contains(err.Error(), "acl.file") {
		t.Fatalf("expected error refusing to clobber external acl.file, got %v", err)
	}
	base["acl"] = map[string]any{"rulesFile": "/etc/hysteria/rules.acl"}
	rulesFileBytes, _ := json.Marshal(base)
	if _, err := injectEgressAndMetaIntoJSONConfig(rulesFileBytes, "http://127.0.0.1:19999/auth", &core.EgressEndpoint{
		Host: "127.0.0.1", Port: 10809,
	}, core.HY2Tuning{}); err == nil || !strings.Contains(err.Error(), "acl.rulesFile") {
		t.Fatalf("expected error refusing to clobber v2.14+ acl.rulesFile, got %v", err)
	}
}

func TestHysteriaOnlineReconciliationAfterCrashRecoversLostPendingKick(t *testing.T) {
	mock := startMockHysteriaStatsServer(t, "hy2_secret", `{}`)
	mock.mu.Lock()
	mock.onlineBody = `{"301": 2, "302": 1}`
	mock.kickStatus = 500 // simulate /kick outage before crash
	mock.mu.Unlock()

	authAddr := reserveFreeLocalAddr(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: hy2_secret
`, authAddr, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}

	// Process 1: syncs [u301, u302], then removes u301 while /kick returns 500, then crashes!
	u301 := panelapi.User{ID: 301, UUID: "uuid-301"}
	u302 := panelapi.User{ID: 302, UUID: "uuid-302"}
	mgr1 := core.NewUserManager(0)
	eng1, _ := NewEngine(core.AttachOptions{ConfigPath: cfgPath}, core.NewTrafficHook(mgr1))
	if err := eng1.Start(); err != nil {
		t.Fatalf("eng1.Start: %v", err)
	}
	if err := mgr1.ApplyEngine(eng1, []panelapi.User{u301, u302}); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.ApplyEngine(eng1, []panelapi.User{u302}); err != nil {
		t.Fatal(err)
	}
	// Simulate process crash while 301 is still in pendingKick and still connected on Hysteria!
	_ = eng1.Close()

	mock.mu.Lock()
	if len(mock.kicked) != 0 {
		t.Fatalf("expected 0 kicks before crash, got %v", mock.kicked)
	}
	mock.kickStatus = 200 // Hysteria management API recovers
	mock.mu.Unlock()

	// Process 2 (cold restart): old user map is EMPTY, panel returns only [u302].
	// R-04: Engine 2 MUST query GET /online, detect rogue online user 301, and kick it!
	mgr2 := core.NewUserManager(0)
	eng2, _ := NewEngine(core.AttachOptions{ConfigPath: cfgPath}, core.NewTrafficHook(mgr2))
	if err := eng2.Start(); err != nil {
		t.Fatalf("eng2.Start: %v", err)
	}
	defer eng2.Close()

	if err := mgr2.ApplyEngine(eng2, []panelapi.User{u302}); err != nil {
		t.Fatalf("eng2 initial ApplyEngine: %v", err)
	}
	mock.mu.Lock()
	gotKicked := append([][]string(nil), mock.kicked...)
	mock.mu.Unlock()
	if len(gotKicked) != 1 || len(gotKicked[0]) != 1 || gotKicked[0][0] != "301" {
		t.Fatalf("R-04 VIOLATION: cold-started engine failed to reconcile GET /online and kick 301; kicked=%v", gotKicked)
	}
}

func TestHysteriaPendingKickGenerationPreventsConcurrentEraseRace(t *testing.T) {
	mock := startMockHysteriaStatsServer(t, "hy2_secret", `{}`)
	entered := make(chan struct{}, 2)
	gate := make(chan struct{})
	mock.mu.Lock()
	mock.kickEntered = entered
	mock.kickGate = gate
	mock.mu.Unlock()

	authAddr := reserveFreeLocalAddr(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: hy2_secret
`, authAddr, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}

	eng, _ := NewEngine(core.AttachOptions{ConfigPath: cfgPath}, core.NewTrafficHook(core.NewUserManager(0)))
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Close()

	// Seed generation 1 for user "301" and start flushPendingKicks in background.
	eng.mu.Lock()
	eng.kickGen = 1
	eng.pendingKick["301"] = pendingKickEntry{gen: 1}
	eng.mu.Unlock()

	done := make(chan struct{})
	go func() {
		eng.flushPendingKicks(context.Background())
		close(done)
	}()

	// Wait until gen 1 POST /kick is actively in-flight at the server.
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight /kick")
	}

	// While gen 1 is in-flight, user "301" is re-added and re-revoked (generation 2!).
	eng.mu.Lock()
	eng.kickGen = 2
	eng.pendingKick["301"] = pendingKickEntry{gen: 2}
	eng.mu.Unlock()

	// Release gen 1 -> returns 200 OK.
	close(gate)
	<-done

	// R-04: Gen 1 completion MUST NOT erase gen 2 from pendingKick!
	eng.mu.Lock()
	remEntry, stillPending := eng.pendingKick["301"]
	eng.mu.Unlock()
	if !stillPending || remEntry.gen != 2 {
		t.Fatalf("R-04 VIOLATION: stale flushPendingKicks erased newer kick generation (stillPending=%v gen=%d, want true/2)", stillPending, remEntry.gen)
	}

	// Next flush drains gen 2.
	mock.mu.Lock()
	mock.kickEntered = nil
	mock.kickGate = nil
	mock.mu.Unlock()
	eng.flushPendingKicks(context.Background())

	eng.mu.Lock()
	_, afterSecond := eng.pendingKick["301"]
	eng.mu.Unlock()
	if afterSecond {
		t.Fatal("expected gen 2 to drain on subsequent flush")
	}
}

func TestHysteriaManagedJSONRollsBackConfigOnProbeFailure(t *testing.T) {
	// Mock trafficStats server with different secret so startup probe fails fast with 401!
	mock := startMockHysteriaStatsServer(t, "server_real_secret", `{}`)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hysteria.json")
	seenPath := filepath.Join(dir, "seen_during_exec.json")
	originalJSON := fmt.Sprintf(`{
  "listen": ":8443",
  "auth": {
    "type": "http",
    "http": {
      "url": "http://127.0.0.1:0/auth"
    }
  },
  "trafficStats": {
    "listen": %q,
    "secret": "wrong_secret_triggers_401"
  }
}
`, mock.Addr())
	if err := os.WriteFile(cfgPath, []byte(originalJSON), 0o640); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(cfgPath, 0o640)
	}

	// -exec-start atomically snapshots cfgPath via a sibling temp file to prove cfgPath
	// WAS rewritten before launch, while mock.onRequest waits for seenPath before returning
	// 401 so Kill()+rollback cannot race with the copy.
	seenTmp := filepath.Join(dir, "seen_during_exec.tmp")
	var execCmd string
	if runtime.GOOS == "windows" {
		// Go's exec.Command("cmd", "/C", ...) escapes literal quotes as \",
		// which breaks cmd.exe parsing; pass pre-quoted paths via env vars.
		t.Setenv("HY2_TEST_SRC", `"`+cfgPath+`"`)
		t.Setenv("HY2_TEST_TMP", `"`+seenTmp+`"`)
		t.Setenv("HY2_TEST_DST", `"`+seenPath+`"`)
		execCmd = `copy /Y %HY2_TEST_SRC% %HY2_TEST_TMP% >NUL && move /Y %HY2_TEST_TMP% %HY2_TEST_DST% >NUL`
	} else {
		execCmd = fmt.Sprintf(`cp %q %q && mv %q %q`, cfgPath, seenTmp, seenTmp, seenPath)
	}
	waitAttempts := 0
	mock.mu.Lock()
	mock.onRequest = func() int {
		mock.mu.Lock()
		waitAttempts++
		attempt := waitAttempts
		mock.mu.Unlock()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(seenPath); statErr == nil {
				return 0
			}
			time.Sleep(5 * time.Millisecond)
		}
		if attempt < 3 {
			return 503
		}
		return 0
	}
	mock.mu.Unlock()

	eng, _ := NewEngine(core.AttachOptions{
		ConfigPath: cfgPath,
		ExecStart:  execCmd,
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1", Port: 10809, Username: "sh_u", Password: "sh_p",
		},
		HY2Tuning: core.HY2Tuning{Enabled: true, UpMbps: 200, DownMbps: 400},
	}, core.NewTrafficHook(core.NewUserManager(0)))

	err := eng.Start()
	if err == nil || !strings.Contains(err.Error(), "trafficStats API") {
		t.Fatalf("expected managed Start() to fail on 401 probe, got %v", err)
	}

	// Confirm the managed config WAS rewritten prior to exec.
	seenBytes, readErr := os.ReadFile(seenPath)
	if readErr != nil {
		t.Fatalf("expected child process to snapshot rewritten config at %s: %v", seenPath, readErr)
	}
	if !strings.Contains(string(seenBytes), egressOutboundName) {
		t.Fatalf("expected rewritten config seen by child to include %s, got:\n%s", egressOutboundName, seenBytes)
	}

	// M-04 CRITICAL ASSERTION: cfgPath on disk MUST be restored byte-for-byte to originalJSON!
	restoredBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredBytes) != originalJSON {
		t.Fatalf("M-04 VIOLATION: managed hysteria config was NOT rolled back on startup failure!\ngot:\n%s\nwant:\n%s", restoredBytes, originalJSON)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("M-02 VIOLATION: expected preserved 0640 after rollback, got %04o", fi.Mode().Perm())
		}
	}
}

func TestHysteriaCredentialRotationKicksOldSessionsAndRetries(t *testing.T) {
	mock := startMockHysteriaStatsServer(t, "hy2_secret", `{}`)
	authAddrCfg := reserveFreeLocalAddr(t)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`listen: :443
auth:
  type: http
  http:
    url: http://%s/auth
trafficStats:
  listen: %s
  secret: hy2_secret
`, authAddrCfg, mock.Addr())), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(mgr)
	eng, _ := NewEngine(core.AttachOptions{ConfigPath: cfgPath}, hook)
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Close()

	uOld := panelapi.User{ID: 301, UUID: "old-uuid-301", Name: "alice"}
	if err := mgr.ApplyEngine(eng, []panelapi.User{uOld}); err != nil {
		t.Fatal(err)
	}

	checkAuth := func(cred string) (bool, string) {
		addr := strings.TrimSuffix(strings.TrimPrefix(eng.AuthURL(), "http://"), "/auth")
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		body := fmt.Sprintf(`{"addr":"198.51.100.14:5555","auth":%q,"tx":1000}`, cred)
		req := fmt.Sprintf("POST /auth HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", addr, len(body), body)
		_, _ = c.Write([]byte(req))
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		for {
			l, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(l) == "" {
				break
			}
		}
		rb, _ := io.ReadAll(br)
		var out struct {
			OK bool   `json:"ok"`
			ID string `json:"id"`
		}
		_ = json.Unmarshal(rb, &out)
		return out.OK, out.ID
	}

	if ok, id := checkAuth("old-uuid-301"); !ok || id != "301" {
		t.Fatalf("initial auth = (%v, %q), want (true, \"301\")", ok, id)
	}

	// Display-Name-only update (same UUID/Password) MUST NOT kick active Hysteria2 sessions.
	uRenamed := panelapi.User{ID: 301, UUID: "old-uuid-301", Name: "alice-renamed"}
	if err := mgr.ApplyEngine(eng, []panelapi.User{uRenamed}); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	kicksAfterRename := len(mock.kicked)
	mock.mu.Unlock()
	if kicksAfterRename != 0 {
		t.Fatalf("display-name-only change must NOT kick active Hysteria2 session, got %d kicks", kicksAfterRename)
	}

	// Simulate transient POST /kick 500 during credential rotation (same ID 301, new UUID!).
	mock.mu.Lock()
	mock.kickStatus = 500
	mock.mu.Unlock()

	uRotated := panelapi.User{ID: 301, UUID: "new-uuid-301", Name: "alice"}
	if err := mgr.ApplyEngine(eng, []panelapi.User{uRotated}); err != nil {
		t.Fatal(err)
	}

	// Old UUID MUST fail auth immediately; new UUID MUST work immediately without lockout.
	if ok, _ := checkAuth("old-uuid-301"); ok {
		t.Fatal("H-01 VIOLATION: old rotated UUID unexpectedly authenticated")
	}
	if ok, id := checkAuth("new-uuid-301"); !ok || id != "301" {
		t.Fatalf("new rotated UUID auth = (%v, %q), want (true, \"301\")", ok, id)
	}

	// Recover POST /kick to 200 OK; next sync has NO user changes, yet the pending
	// rotation kick for active ID "301" MUST survive and execute!
	mock.mu.Lock()
	mock.kickStatus = 200
	mock.mu.Unlock()

	if err := mgr.ApplyEngine(eng, []panelapi.User{uRotated}); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	kickedAfterRetry := append([][]string(nil), mock.kicked...)
	mock.mu.Unlock()
	if len(kickedAfterRetry) != 1 || len(kickedAfterRetry[0]) != 1 || kickedAfterRetry[0][0] != "301" {
		t.Fatalf("H-01 VIOLATION: rotated credential failed to kick [[\"301\"]] on retry; got %v", kickedAfterRetry)
	}

	// Next unchanged sync must NOT re-kick already-drained rotation.
	if err := mgr.ApplyEngine(eng, []panelapi.User{uRotated}); err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	totalKicks := len(mock.kicked)
	mock.mu.Unlock()
	if totalKicks != 1 {
		t.Fatalf("expected rotation kick to drain after 200 OK, got %d total kicks", totalKicks)
	}
}

func TestAuthCallbackChecksInboundMembership(t *testing.T) {
	m := core.NewUserManager(0)
	if err := m.ApplyEngineByInbound(nil, map[string][]panelapi.User{"hy": {{ID: 1, UUID: "one"}}, "other": {{ID: 2, UUID: "two"}}}); err != nil {
		t.Fatal(err)
	}
	s := authServer{hook: core.NewTrafficHook(m), inboundTag: "hy"}
	for _, cred := range []string{"two", "label:two", "1"} {
		if got := s.authenticate([]byte(fmt.Sprintf(`{"auth":%q}`, cred))); got != `{"ok":false}` {
			t.Fatalf("foreign credential accepted: %s", got)
		}
	}
	if got := s.authenticate([]byte(`{"auth":"one"}`)); got != `{"ok":true,"id":"1"}` {
		t.Fatal(got)
	}
}
