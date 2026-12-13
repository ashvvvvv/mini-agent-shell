package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type recordedSocks5Req struct {
	Atyp byte
	Host string
	Port int
}

type mockSocks5Upstream struct {
	ln       net.Listener
	user     string
	pass     string
	handler  func(conn net.Conn, host string, port int)
	mu       sync.Mutex
	requests []recordedSocks5Req
}

func startMockSocks5Upstream(t *testing.T, user, pass string, handler func(conn net.Conn, host string, port int)) *mockSocks5Upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	m := &mockSocks5Upstream{
		ln:      ln,
		user:    user,
		pass:    pass,
		handler: handler,
	}
	go m.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockSocks5Upstream) URL() string {
	addr := m.ln.Addr().String()
	if m.user != "" || m.pass != "" {
		return fmt.Sprintf("socks5://%s:%s@%s", m.user, m.pass, addr)
	}
	return "socks5://" + addr
}

func (m *mockSocks5Upstream) Requests() []recordedSocks5Req {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedSocks5Req, len(m.requests))
	copy(out, m.requests)
	return out
}

func (m *mockSocks5Upstream) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handleConn(c)
	}
}

func (m *mockSocks5Upstream) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	if m.user != "" || m.pass != "" {
		_, _ = c.Write([]byte{0x05, 0x02})
		var verLen [2]byte
		if _, err := io.ReadFull(c, verLen[:]); err != nil || verLen[0] != 0x01 {
			return
		}
		uBytes := make([]byte, verLen[1])
		if _, err := io.ReadFull(c, uBytes); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		pBytes := make([]byte, pLen[0])
		if _, err := io.ReadFull(c, pBytes); err != nil {
			return
		}
		if string(uBytes) != m.user || string(pBytes) != m.pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	atyp := reqHdr[3]
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))

	m.mu.Lock()
	m.requests = append(m.requests, recordedSocks5Req{Atyp: atyp, Host: host, Port: port})
	m.mu.Unlock()

	// Send SOCKS5 success reply
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	if m.handler != nil {
		m.handler(c, host, port)
	}
}

func dialSSHClient(addr, user, pass string, hostKeyCallback gossh.HostKeyCallback) (*gossh.Client, error) {
	if hostKeyCallback == nil {
		hostKeyCallback = gossh.InsecureIgnoreHostKey()
	}
	cfg := &gossh.ClientConfig{
		User:            user,
		Auth:            []gossh.AuthMethod{gossh.Password(pass)},
		HostKeyCallback: hostKeyCallback,
		Timeout:         5 * time.Second,
	}
	return gossh.Dial("tcp", addr, cfg)
}

func openDirectTCPIP(client *gossh.Client, destHost string, destPort uint32) (gossh.Channel, error) {
	payload := gossh.Marshal(&directTCPIPPayload{
		DestHost: destHost,
		DestPort: destPort,
		OrigHost: "127.0.0.1",
		OrigPort: 54321,
	})
	ch, reqs, err := client.OpenChannel("direct-tcpip", payload)
	if err != nil {
		return nil, err
	}
	go gossh.DiscardRequests(reqs)
	return ch, nil
}

func TestMultiInboundDirectTCPIPSocks5DomainPassthroughAndAccounting(t *testing.T) {
	respSuffix1 := bytes.Repeat([]byte("A"), 500)
	respSuffix2 := bytes.Repeat([]byte("B"), 620)

	up1 := startMockSocks5Upstream(t, "", "", func(conn net.Conn, host string, port int) {
		reqData, err := io.ReadAll(conn)
		if err != nil {
			return
		}
		reply := append([]byte(fmt.Sprintf("UP1[%s:%d]:", host, port)), reqData...)
		reply = append(reply, respSuffix1...)
		_, _ = conn.Write(reply)
	})

	up2 := startMockSocks5Upstream(t, "bridge-u", "bridge-p", func(conn net.Conn, host string, port int) {
		reqData, err := io.ReadAll(conn)
		if err != nil {
			return
		}
		reply := append([]byte(fmt.Sprintf("UP2[%s:%d]:", host, port)), reqData...)
		reply = append(reply, respSuffix2...)
		_, _ = conn.Write(reply)
	})

	cfgPath := filepath.Join(t.TempDir(), "ssh.json")
	cfgBytes, err := json.MarshalIndent(Config{
		HostKeyPath: filepath.Join(t.TempDir(), "ssh_host_ed25519_key"),
		Inbounds: []InboundConfig{
			{Tag: "ssh-101-in", Listen: "127.0.0.1", Port: 0, Upstream: up1.URL()},
			{Tag: "ssh-102-in", Listen: "127.0.0.1", Port: 0, Upstream: up2.URL()},
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	userMgr := core.NewUserManagerWithOptions(0, true)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngine(core.AttachOptions{ConfigPath: cfgPath}, hook)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	u1 := panelapi.User{ID: 1001, UUID: "550e8400-e29b-41d4-a716-446655440001"}
	u2 := panelapi.User{ID: 1002, UUID: "550e8400-e29b-41d4-a716-446655440002"}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{
		"ssh-101-in": {u1},
		"ssh-102-in": {u1, u2},
	}); err != nil {
		t.Fatalf("ApplyEngineByInbound: %v", err)
	}

	// Inbound 1: User 1001 opens direct-tcpip to domain "api.hkt.example:443".
	c1, err := dialSSHClient(engine.BoundAddr("ssh-101-in"), u1.UUID, u1.UUID, nil)
	if err != nil {
		t.Fatalf("dial ssh-101-in: %v", err)
	}
	defer c1.Close()

	ch1, err := openDirectTCPIP(c1, "api.hkt.example", 443)
	if err != nil {
		t.Fatalf("openDirectTCPIP 1: %v", err)
	}
	req1 := []byte("GET /trace HTTP/1.1\r\nHost: api.hkt.example\r\n\r\n")
	if _, err := ch1.Write(req1); err != nil {
		t.Fatalf("write ch1: %v", err)
	}
	if err := ch1.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite ch1: %v", err)
	}
	got1, err := io.ReadAll(ch1)
	if err != nil {
		t.Fatalf("read ch1: %v", err)
	}
	_ = ch1.Close()

	want1 := append([]byte("UP1[api.hkt.example:443]:"), req1...)
	want1 = append(want1, respSuffix1...)
	if !bytes.Equal(got1, want1) {
		t.Fatalf("ch1 response mismatch: got %d bytes, want %d bytes", len(got1), len(want1))
	}

	// Verify User 1002 is NOT authorized on ssh-101-in (isolated per-inbound user table).
	if badClient, err := dialSSHClient(engine.BoundAddr("ssh-101-in"), u2.UUID, u2.UUID, nil); err == nil {
		_ = badClient.Close()
		t.Fatal("expected user 1002 to be rejected on ssh-101-in")
	}

	// Inbound 2: User 1002 opens direct-tcpip to domain "api.starhub.example:8443".
	c2, err := dialSSHClient(engine.BoundAddr("ssh-102-in"), u2.UUID, u2.UUID, nil)
	if err != nil {
		t.Fatalf("dial ssh-102-in: %v", err)
	}
	defer c2.Close()

	ch2, err := openDirectTCPIP(c2, "api.starhub.example", 8443)
	if err != nil {
		t.Fatalf("openDirectTCPIP 2: %v", err)
	}
	req2 := bytes.Repeat([]byte("payload-node-102-"), 11)
	if _, err := ch2.Write(req2); err != nil {
		t.Fatalf("write ch2: %v", err)
	}
	if err := ch2.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite ch2: %v", err)
	}
	got2, err := io.ReadAll(ch2)
	if err != nil {
		t.Fatalf("read ch2: %v", err)
	}
	_ = ch2.Close()

	want2 := append([]byte("UP2[api.starhub.example:8443]:"), req2...)
	want2 = append(want2, respSuffix2...)
	if !bytes.Equal(got2, want2) {
		t.Fatalf("ch2 response mismatch: got %d bytes, want %d bytes", len(got2), len(want2))
	}

	// Verify SOCKS5 ATYP 0x03 domain passthrough on both upstreams.
	reqs1 := up1.Requests()
	if len(reqs1) != 1 || reqs1[0].Atyp != 0x03 || reqs1[0].Host != "api.hkt.example" || reqs1[0].Port != 443 {
		t.Fatalf("upstream 1 socks5 requests = %+v, want ATYP 0x03 api.hkt.example:443", reqs1)
	}
	reqs2 := up2.Requests()
	if len(reqs2) != 1 || reqs2[0].Atyp != 0x03 || reqs2[0].Host != "api.starhub.example" || reqs2[0].Port != 8443 {
		t.Fatalf("upstream 2 socks5 requests = %+v, want ATYP 0x03 api.starhub.example:8443", reqs2)
	}

	// PollStats must be a no-op so bytes are never double-counted.
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats: %v", err)
	}

	// Wait briefly for server goroutines to finish final counter writes before asserting exact deltas.
	wantDelta1 := [2]int64{int64(len(req1)), int64(len(want1))}
	wantDelta2 := [2]int64{int64(len(req2)), int64(len(want2))}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := hook.Snapshot(false)
		if snap["ssh-101-in"]["1001"] == wantDelta1 && snap["ssh-102-in"]["1002"] == wantDelta2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	delta := hook.SnapshotDelta()
	if got := delta["ssh-101-in"]["1001"]; got != wantDelta1 {
		t.Fatalf("delta[ssh-101-in][1001] = %v, want %v ([upload, download])", got, wantDelta1)
	}
	if got := delta["ssh-102-in"]["1002"]; got != wantDelta2 {
		t.Fatalf("delta[ssh-102-in][1002] = %v, want %v ([upload, download])", got, wantDelta2)
	}
}

func TestWrongPasswordChannelRestrictionsAndSSRFBlocking(t *testing.T) {
	// Start a forbidden local TCP listener to confirm SSRF probes never reach it.
	var hitCount int
	var hitMu sync.Mutex
	localSecretLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localSecretLn.Close()
	secretPort := uint32(localSecretLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := localSecretLn.Accept()
			if err != nil {
				return
			}
			hitMu.Lock()
			hitCount++
			hitMu.Unlock()
			_ = c.Close()
		}
	}()

	up := startMockSocks5Upstream(t, "", "", func(conn net.Conn, _ string, _ int) {
		_, _ = conn.Write([]byte("unexpected"))
	})

	userMgr := core.NewUserManagerWithOptions(0, true)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineFromConfig(Config{
		Inbounds: []InboundConfig{
			{Tag: "ssh-socks-in", Listen: "127.0.0.1", Port: 0, Upstream: up.URL()},
			{Tag: "ssh-direct-in", Listen: "127.0.0.1", Port: 0, Upstream: "direct"},
		},
	}, core.AttachOptions{}, hook)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	validUser := panelapi.User{ID: 501, UUID: "uuid-valid-501"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{validUser}); err != nil {
		t.Fatal(err)
	}

	// 1. Wrong password and unknown user must fail SSH handshake.
	if c, err := dialSSHClient(engine.BoundAddr("ssh-socks-in"), validUser.UUID, "wrong-password", nil); err == nil {
		_ = c.Close()
		t.Fatal("expected wrong password to be rejected")
	}
	if c, err := dialSSHClient(engine.BoundAddr("ssh-socks-in"), "unknown-uuid", validUser.UUID, nil); err == nil {
		_ = c.Close()
		t.Fatal("expected unknown username to be rejected")
	}

	// 2. Non-direct-tcpip channels ("session", "tcpip-forward") must be rejected with Prohibited.
	socksSSH, err := dialSSHClient(engine.BoundAddr("ssh-socks-in"), validUser.UUID, validUser.UUID, nil)
	if err != nil {
		t.Fatalf("dial valid user on ssh-socks-in: %v", err)
	}
	defer socksSSH.Close()

	if sess, err := socksSSH.NewSession(); err == nil {
		_ = sess.Close()
		t.Fatal("expected SSH 'session' channel to be prohibited")
	}
	if ch, _, err := socksSSH.OpenChannel("tcpip-forward", nil); err == nil {
		_ = ch.Close()
		t.Fatal("expected SSH 'tcpip-forward' channel to be prohibited")
	}

	// 3. Invalid DestHost / DestPort must be rejected.
	if ch, err := openDirectTCPIP(socksSSH, "", 443); err == nil {
		_ = ch.Close()
		t.Fatal("expected empty DestHost to be rejected")
	}
	if ch, err := openDirectTCPIP(socksSSH, "example.com", 0); err == nil {
		_ = ch.Close()
		t.Fatal("expected DestPort 0 to be rejected")
	}
	if ch, err := openDirectTCPIP(socksSSH, "example.com", 70000); err == nil {
		_ = ch.Close()
		t.Fatal("expected DestPort > 65535 to be rejected")
	}

	// 4. Loopback, RFC1918, link-local, IPv6 private/loopback, and localhost must be blocked
	//    on BOTH socks5://127.0.0.1:... inbounds AND direct inbounds!
	directSSH, err := dialSSHClient(engine.BoundAddr("ssh-direct-in"), validUser.UUID, validUser.UUID, nil)
	if err != nil {
		t.Fatalf("dial valid user on ssh-direct-in: %v", err)
	}
	defer directSSH.Close()

	blockedHosts := []string{
		"127.0.0.1",
		"127.1.2.3",
		"0.0.0.0",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.1",
		"192.168.1.1",
		"169.254.169.254",
		"::1",
		"[::1]",
		"::ffff:127.0.0.1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"localhost",
		"sub.localhost",
	}
	for _, client := range []*gossh.Client{socksSSH, directSSH} {
		for _, host := range blockedHosts {
			if ch, err := openDirectTCPIP(client, host, secretPort); err == nil {
				_ = ch.Close()
				t.Fatalf("expected SSRF target %q to be rejected", host)
			}
		}
	}

	hitMu.Lock()
	gotHits := hitCount
	hitMu.Unlock()
	if gotHits != 0 {
		t.Fatalf("forbidden loopback listener received %d connection(s), want 0", gotHits)
	}
	if len(up.Requests()) != 0 {
		t.Fatalf("mock socks5 upstream received unexpected SSRF requests: %+v", up.Requests())
	}
}

func TestHotUserSyncAndInstantActiveSessionKick(t *testing.T) {
	up := startMockSocks5Upstream(t, "", "", func(conn net.Conn, _ string, _ int) {
		_, _ = io.Copy(conn, conn)
	})

	userMgr := core.NewUserManagerWithOptions(0, true)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineFromConfig(Config{
		Inbounds: []InboundConfig{
			{Tag: "ssh-in", Listen: "127.0.0.1", Port: 0, Upstream: up.URL()},
		},
	}, core.AttachOptions{}, hook)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	addr := engine.BoundAddr("ssh-in")
	userA := panelapi.User{ID: 2001, UUID: "uuid-hot-a"}
	userB := panelapi.User{ID: 2002, UUID: "uuid-hot-b"}

	// Initially sync only userA.
	if err := userMgr.ApplyEngine(engine, []panelapi.User{userA}); err != nil {
		t.Fatal(err)
	}
	if c, err := dialSSHClient(addr, userB.UUID, userB.UUID, nil); err == nil {
		_ = c.Close()
		t.Fatal("expected userB to fail before hot add")
	}

	// UserA connects and opens a persistent echo stream.
	clientA, err := dialSSHClient(addr, userA.UUID, userA.UUID, nil)
	if err != nil {
		t.Fatalf("dial userA: %v", err)
	}
	defer clientA.Close()
	chA, err := openDirectTCPIP(clientA, "echo.live.example", 443)
	if err != nil {
		t.Fatalf("openDirectTCPIP userA: %v", err)
	}
	defer chA.Close()

	ping := []byte("ping-before-hot-sync")
	if _, err := chA.Write(ping); err != nil {
		t.Fatal(err)
	}
	pong := make([]byte, len(ping))
	if _, err := io.ReadFull(chA, pong); err != nil || !bytes.Equal(pong, ping) {
		t.Fatalf("echo A before hot add failed: err=%v got=%q", err, pong)
	}

	// Hot-add userB without restarting listener; userA's active channel stays alive!
	if err := userMgr.ApplyEngine(engine, []panelapi.User{userA, userB}); err != nil {
		t.Fatal(err)
	}
	if engine.BoundAddr("ssh-in") != addr {
		t.Fatalf("listener address changed during hot sync: %q -> %q", addr, engine.BoundAddr("ssh-in"))
	}

	clientB, err := dialSSHClient(addr, userB.UUID, userB.UUID, nil)
	if err != nil {
		t.Fatalf("dial hot-added userB: %v", err)
	}
	defer clientB.Close()
	chB, err := openDirectTCPIP(clientB, "echo.live.example", 443)
	if err != nil {
		t.Fatalf("openDirectTCPIP userB: %v", err)
	}
	defer chB.Close()

	// Both chA and chB are simultaneously active. Now remove userA while keeping userB!
	readDoneA := make(chan error, 1)
	go func() {
		var buf [16]byte
		_, rerr := chA.Read(buf[:])
		readDoneA <- rerr
	}()

	if err := userMgr.ApplyEngine(engine, []panelapi.User{userB}); err != nil {
		t.Fatal(err)
	}

	select {
	case rerr := <-readDoneA:
		if rerr == nil {
			t.Fatal("expected kicked userA channel Read to return EOF/error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for active SSH session of removed userA to be kicked")
	}

	// Removed userA cannot reconnect.
	if c, err := dialSSHClient(addr, userA.UUID, userA.UUID, nil); err == nil {
		_ = c.Close()
		t.Fatal("expected removed userA to fail new SSH auth")
	}

	// Meanwhile userB's existing SSH channel continues forwarding cleanly!
	msgB := []byte("userB-still-alive-after-kick")
	if _, err := chB.Write(msgB); err != nil {
		t.Fatalf("write chB after userA kick: %v", err)
	}
	gotB := make([]byte, len(msgB))
	if _, err := io.ReadFull(chB, gotB); err != nil || !bytes.Equal(gotB, msgB) {
		t.Fatalf("read chB after userA kick: err=%v got=%q", err, gotB)
	}
}

func TestHostKeyGeneratePersistReloadAndInMemory(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "nested", "ssh_host_ed25519_key")

	// 1. Missing keyPath generates & persists atomic 0600 OpenSSH Ed25519 private key.
	e1, err := NewEngineFromConfig(Config{
		HostKeyPath: keyPath,
		Inbounds:    []InboundConfig{{Tag: "ssh-in", Listen: "127.0.0.1", Port: 0, Upstream: "direct"}},
	}, core.AttachOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e1.Start(); err != nil {
		t.Fatalf("e1.Start: %v", err)
	}
	pub1 := e1.HostPublicKeyAuthorized()
	if !strings.HasPrefix(pub1, "ssh-ed25519 ") {
		t.Fatalf("unexpected generated public key %q", pub1)
	}
	if err := e1.Close(); err != nil {
		t.Fatalf("e1.Close: %v", err)
	}

	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("Stat persisted host key: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("host key permissions = %o, want 0600", st.Mode().Perm())
	}
	rawPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	parsedSigner, err := gossh.ParsePrivateKey(rawPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey persisted key: %v", err)
	}

	// 2. Second Engine instance loads the exact same persisted host key and passes FixedHostKey verification.
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	e2, err := NewEngineFromConfig(Config{
		HostKeyPath: keyPath,
		Inbounds:    []InboundConfig{{Tag: "ssh-in", Listen: "127.0.0.1", Port: 0, Upstream: "direct"}},
	}, core.AttachOptions{}, hook)
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.Start(); err != nil {
		t.Fatalf("e2.Start: %v", err)
	}
	defer e2.Close()

	if pub2 := e2.HostPublicKeyAuthorized(); pub2 != pub1 {
		t.Fatalf("reloaded public key = %q, want %q", pub2, pub1)
	}
	u := panelapi.User{ID: 77, UUID: "uuid-hostkey-verify"}
	if err := userMgr.ApplyEngine(e2, []panelapi.User{u}); err != nil {
		t.Fatal(err)
	}
	verifiedClient, err := dialSSHClient(e2.BoundAddr("ssh-in"), u.UUID, u.UUID, gossh.FixedHostKey(parsedSigner.PublicKey()))
	if err != nil {
		t.Fatalf("SSH handshake with FixedHostKey failed: %v", err)
	}
	_ = verifiedClient.Close()

	// 3. Empty HostKeyPath uses an in-memory Ed25519 key without creating files.
	e3, err := NewEngineFromConfig(Config{
		HostKeyPath: "",
		Inbounds:    []InboundConfig{{Tag: "ssh-mem", Listen: "127.0.0.1", Port: 0, Upstream: "direct"}},
	}, core.AttachOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e3.Start(); err != nil {
		t.Fatalf("e3.Start: %v", err)
	}
	if !strings.HasPrefix(e3.HostPublicKeyAuthorized(), "ssh-ed25519 ") {
		t.Fatalf("unexpected in-memory public key %q", e3.HostPublicKeyAuthorized())
	}
	_ = e3.Close()
}

func TestMarshalConfigIRSingleFallbackAndBindRollback(t *testing.T) {
	// 1. MarshalConfigIR multi-node topology with socks5 and direct outbounds.
	ir := core.ConfigIR{
		Inbounds: []core.InboundIR{
			{
				Tag:      "ssh-101-in",
				Protocol: "ssh",
				Listen:   "198.51.100.10",
				Port:     2222,
				SSH:      &core.SSHIR{HostKeyPath: "/etc/mini-agent-shell/ssh_host_ed25519_key"},
			},
			{
				Tag:      "ssh-102-in",
				Protocol: "ssh",
				Listen:   "198.51.100.10",
				Port:     24802,
			},
		},
		Outbounds: []core.OutboundIR{
			{Tag: "direct", Protocol: "direct"},
			{Tag: "node-ssh-101-out", Protocol: "socks5", Server: "127.0.0.1", Port: 10801},
		},
		Routes: []core.RouteRuleIR{
			{InboundTag: "ssh-101-in", OutboundTag: "node-ssh-101-out"},
			{InboundTag: "ssh-102-in", OutboundTag: "direct"},
		},
		FinalOutbound: "block",
	}

	raw, err := MarshalConfigIR(ir)
	if err != nil {
		t.Fatalf("MarshalConfigIR: %v", err)
	}
	var parsed Config
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("Unmarshal rendered config: %v", err)
	}
	if parsed.HostKeyPath != "/etc/mini-agent-shell/ssh_host_ed25519_key" {
		t.Fatalf("HostKeyPath = %q", parsed.HostKeyPath)
	}
	if len(parsed.Inbounds) != 2 ||
		parsed.Inbounds[0].Upstream != "socks5://127.0.0.1:10801" ||
		parsed.Inbounds[1].Upstream != "direct" {
		t.Fatalf("unexpected marshaled inbounds: %+v", parsed.Inbounds)
	}

	// 2. Single-inbound tag override + EgressProxy fallback when upstream is empty/direct.
	norm, err := normalizeConfig(Config{
		Inbounds: []InboundConfig{{Listen: "127.0.0.1", Port: 2222}},
	}, core.AttachOptions{
		InboundTag: "custom-ssh-tag",
		EgressProxy: &core.EgressEndpoint{
			Host:     "127.0.0.1",
			Port:     10809,
			Username: "sh_u",
			Password: "sh_p",
		},
	})
	if err != nil {
		t.Fatalf("normalizeConfig: %v", err)
	}
	if norm.Inbounds[0].Tag != "custom-ssh-tag" || norm.Inbounds[0].Upstream != "socks5://sh_u:sh_p@127.0.0.1:10809" {
		t.Fatalf("unexpected normalized single inbound: %+v", norm.Inbounds[0])
	}

	// 3. Start() rolls back already-bound listeners if a subsequent inbound fails to bind.
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedLn.Close()
	occupiedPort := occupiedLn.Addr().(*net.TCPAddr).Port

	freeProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	firstPort := freeProbe.Addr().(*net.TCPAddr).Port
	_ = freeProbe.Close()

	badEngine, err := NewEngineFromConfig(Config{
		Inbounds: []InboundConfig{
			{Tag: "ssh-ok", Listen: "127.0.0.1", Port: firstPort, Upstream: "direct"},
			{Tag: "ssh-conflict", Listen: "127.0.0.1", Port: occupiedPort, Upstream: "direct"},
		},
	}, core.AttachOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := badEngine.Start(); err == nil {
		_ = badEngine.Close()
		t.Fatal("expected Start() to fail on occupied port")
	}

	// Verify firstPort was cleanly closed on rollback and can be bound immediately.
	rebind, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", firstPort))
	if err != nil {
		t.Fatalf("expected rolled-back port %d to be free, got: %v", firstPort, err)
	}
	_ = rebind.Close()
}

func TestPerInboundHostKeysAndExport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "local")
	local, err := LoadOrCreateHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := ExportHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if exported.FingerprintSHA256 != gossh.FingerprintSHA256(local.PublicKey()) || exported.PublicKeyAuthorized != strings.TrimSpace(string(gossh.MarshalAuthorizedKey(local.PublicKey()))) {
		t.Fatal("export changed public identity")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, _ := gossh.NewPublicKey(pub)
	seed := base64.StdEncoding.EncodeToString(priv.Seed())
	cfg := Config{HostKeyPath: path, Inbounds: []InboundConfig{{Tag: "local", Listen: "127.0.0.1"}, {Tag: "seed", Listen: "127.0.0.1", HostPrivateKey: seed}, {Tag: "pem", Listen: "127.0.0.1", HostPrivateKey: exported.PrivateKeyPEM}}}
	e, err := NewEngineFromConfig(cfg, core.AttachOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	keys := e.SSHPublicKeys()
	if len(keys) != 3 || keys[0] != exported.PublicKeyAuthorized || keys[1] != strings.TrimSpace(string(gossh.MarshalAuthorizedKey(sshPub))) || keys[2] != keys[0] {
		t.Fatal("inbound signers mismatch")
	}
	if _, err = parseHostPrivateKey("bad"); err == nil {
		t.Fatal("invalid managed key accepted")
	}
	if _, err = ExportHostKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("export must never create a key")
	}
}
