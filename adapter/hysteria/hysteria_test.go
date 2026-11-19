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

func TestHysteriaAuthCallbackKeepAliveKickAndTrafficMetrics(t *testing.T) {
	// Start a real loopback mock Hysteria 2 trafficStats API server.
	statsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer statsLn.Close()

	var mu sync.Mutex
	// Historical traffic present BEFORE attach (rx=client upload, tx=client download).
	trafficBody := `{"301":{"tx":500000,"rx":200000}}`
	var kicked [][]string

	go func() {
		for {
			c, err := statsLn.Accept()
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
						// Must match raw secret (NOT "Bearer ...").
						if strings.TrimSpace(v) == "hy2_secret_token" {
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
					mu.Lock()
					respBody := trafficBody
					mu.Unlock()
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(respBody), respBody)
					_, _ = conn.Write([]byte(resp))
				case method == "POST" && path == "/kick":
					var ids []string
					_ = json.Unmarshal(body, &ids)
					mu.Lock()
					kicked = append(kicked, ids)
					mu.Unlock()
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				default:
					_, _ = conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				}
			}(c)
		}
	}()

	// Write a standard YAML Hysteria 2 server config to verify pure-stdlib YAML parsing.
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
`, statsLn.Addr().String())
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

	// Sync initial user 301.
	u301 := panelapi.User{ID: 301, UUID: "uuid-hy2-301", SpeedLimit: 100}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u301}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}

	// 1. Test persistent HTTP/1.1 keep-alive auth requests against our auth callback.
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

	if ok, id := sendAuth("uuid-hy2-301"); !ok || id != "301" {
		t.Fatalf("active uuid auth = (%v, %q), want (true, \"301\")", ok, id)
	}
	if ok, id := sendAuth("alice:uuid-hy2-301"); !ok || id != "301" {
		t.Fatalf("user:uuid auth = (%v, %q), want (true, \"301\")", ok, id)
	}
	if ok, _ := sendAuth("invalid-uuid"); ok {
		t.Fatal("expected invalid uuid to be rejected")
	}

	// 2. PollStats before new traffic -> seeded historical traffic must NOT be billed.
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats baseline: %v", err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 delta for historical baseline, got %v", snap)
	}

	// 3. New traffic: rx +1500 (user upload -> Up), tx +3000 (user download -> Down).
	mu.Lock()
	trafficBody = `{"301":{"tx":503000,"rx":201500}}`
	mu.Unlock()
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats delta: %v", err)
	}
	d1 := hook.SnapshotDelta()
	if got := d1["hy2-in"]["301"]; got != [2]int64{1500, 3000} {
		t.Fatalf("d1[hy2-in][301] = %v, want [1500 3000]", got)
	}
	hook.CommitSnapshot(d1)

	// 4. Hysteria restart counter reset (rx=400, tx=800).
	mu.Lock()
	trafficBody = `{"301":{"tx":800,"rx":400}}`
	mu.Unlock()
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats restart: %v", err)
	}
	d2 := hook.SnapshotDelta()
	if got := d2["hy2-in"]["301"]; got != [2]int64{400, 800} {
		t.Fatalf("d2[hy2-in][301] after restart = %v, want [400 800]", got)
	}

	// 5. Speed-limit-only update must trigger ZERO /kick requests!
	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 301, UUID: "uuid-hy2-301", SpeedLimit: 500}}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	kickCount := len(kicked)
	mu.Unlock()
	if kickCount != 0 {
		t.Fatalf("expected 0 kick calls on speed-limit change, got %d", kickCount)
	}

	// 6. Removing user 301 must trigger POST /kick ["301"] AND reject new auth immediately!
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotKicked := kicked
	mu.Unlock()
	if len(gotKicked) != 1 || len(gotKicked[0]) != 1 || gotKicked[0][0] != "301" {
		t.Fatalf("expected kick [[\"301\"]], got %v", gotKicked)
	}
	if ok, _ := sendAuth("uuid-hy2-301"); ok {
		t.Fatal("expected removed user 301 to be rejected by auth callback")
	}
}

func TestMarshalHysteriaConfigIRAndJSONEgressInjection(t *testing.T) {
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
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	if root["listen"] != ":8443" || root["ignoreClientBandwidth"] != true {
		t.Fatalf("unexpected hysteria root: %#v", root)
	}
	bw := root["bandwidth"].(map[string]any)
	if bw["up"] != "100 mbps" || bw["down"] != "200 mbps" {
		t.Fatalf("unexpected bandwidth: %#v", bw)
	}
	obfs := root["obfs"].(map[string]any)
	if obfs["type"] != "salamander" {
		t.Fatalf("unexpected obfs: %#v", obfs)
	}

	// Test JSON egress + HY2Tuning injection.
	injected, err := injectEgressAndMetaIntoJSONConfig(raw, "http://127.0.0.1:19999/auth", &core.EgressEndpoint{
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
	outs := inj["outbounds"].([]any)
	o0 := outs[0].(map[string]any)
	if o0["name"] != egressOutboundName || o0["type"] != "socks5" {
		t.Fatalf("unexpected injected outbound: %#v", o0)
	}
	acl := inj["acl"].(map[string]any)["inline"].([]any)
	if len(acl) != 1 || acl[0] != egressOutboundName+"(all)" {
		t.Fatalf("unexpected acl: %#v", acl)
	}
}
