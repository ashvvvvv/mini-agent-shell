package egress

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func startEchoServers(t *testing.T) (*net.TCPAddr, *net.UDPAddr, func()) {
	t.Helper()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpTarget := tcpLn.Addr().(*net.TCPAddr)

	udpTargetConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = tcpLn.Close()
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTargetConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTargetConn.WriteToUDP(buf[:n], addr)
		}
	}()
	udpTarget := udpTargetConn.LocalAddr().(*net.UDPAddr)

	cleanup := func() {
		_ = tcpLn.Close()
		_ = udpTargetConn.Close()
	}
	return tcpTarget, udpTarget, cleanup
}

func dialSocks5WithCreds(t *testing.T, addr, user, pass string) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", addr, err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(c, methodResp[:]); err != nil || methodResp[1] != 0x02 {
		_ = c.Close()
		t.Fatalf("unexpected methodResp: %v, err=%v", methodResp, err)
	}
	authBuf := append([]byte{0x01, byte(len(user))}, []byte(user)...)
	authBuf = append(authBuf, byte(len(pass)))
	authBuf = append(authBuf, []byte(pass)...)
	if _, err := c.Write(authBuf); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil {
		_ = c.Close()
		t.Fatalf("read authResp: %v", err)
	}
	return c, authResp[1]
}

func socks5Connect(t *testing.T, c net.Conn, target *net.TCPAddr) {
	t.Helper()
	ip4 := target.IP.To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(target.Port >> 8), byte(target.Port)}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("connect reply failed: %v err=%v", rep, err)
	}
}

func socks5UDPAssociate(t *testing.T, c net.Conn) *net.UDPAddr {
	t.Helper()
	udpReq := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(udpReq); err != nil {
		t.Fatal(err)
	}
	var udpRep [10]byte
	if _, err := io.ReadFull(c, udpRep[:]); err != nil || udpRep[1] != 0x00 {
		t.Fatalf("udp associate reply failed: %v err=%v", udpRep, err)
	}
	relayPort := int(binary.BigEndian.Uint16(udpRep[8:10]))
	return &net.UDPAddr{IP: net.IP(udpRep[4:8]), Port: relayPort}
}

func buildTestUDPDatagram(target *net.UDPAddr, payload []byte) []byte {
	buf := make([]byte, maxUDPHeaderLen+len(payload))
	hdrLen := writeSocks5UDPHeaderInPlace(buf[:maxUDPHeaderLen], target)
	copy(buf[maxUDPHeaderLen:], payload)
	return buf[maxUDPHeaderLen-hdrLen:]
}

func TestLocalSOCKS5TCPAndUDPEgress(t *testing.T) {
	tcpTarget, udpTarget, cleanup := startEchoServers(t)
	defer cleanup()

	userMgr := core.NewUserManager(100)
	hook := core.NewTrafficHook(userMgr)

	srv, err := StartServer(Options{
		ListenAddr:     "127.0.0.1:0",
		RequireAuth:    true,
		InboundTag:     "egress-test",
		AccountTraffic: false,
	}, hook)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()
	ep := srv.Endpoint()

	// 1. Test TCP CONNECT.
	c1, status := dialSocks5WithCreds(t, srv.Addr(), ep.Username, ep.Password)
	if status != 0x00 {
		t.Fatalf("auth status = %d, want 0", status)
	}
	defer c1.Close()
	socks5Connect(t, c1, tcpTarget)

	msg := []byte("hello-egress-tcp")
	if _, err := c1.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(msg) {
		t.Fatalf("tcp echo = %q, want %q", got, msg)
	}

	// 2. Test UDP ASSOCIATE.
	c2, status := dialSocks5WithCreds(t, srv.Addr(), ep.Username, ep.Password)
	if status != 0x00 {
		t.Fatalf("auth status = %d, want 0", status)
	}
	defer c2.Close()
	relayAddr := socks5UDPAssociate(t, c2)

	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localUDP.Close()

	udpPayload := []byte("hello-egress-udp")
	dgram := buildTestUDPDatagram(udpTarget, udpPayload)
	if _, err := localUDP.WriteToUDP(dgram, relayAddr); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 1024)
	n, _, err := localUDP.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, hlen, err := parseSocks5UDPDatagram(rbuf[:n])
	if err != nil {
		t.Fatalf("parse reply datagram: %v", err)
	}
	if string(rbuf[hlen:n]) != string(udpPayload) {
		t.Fatalf("udp echo = %q, want %q", rbuf[hlen:n], udpPayload)
	}
}

func TestDynamicPerUserAuthAccountingAndInstantKick(t *testing.T) {
	tcpTarget, udpTarget, cleanup := startEchoServers(t)
	defer cleanup()

	userMgr := core.NewUserManager(0)
	if err := userMgr.ApplyEngine(nil, []panelapi.User{
		{ID: 301, UUID: "uuid-301", SpeedLimit: 0},
		{ID: 302, UUID: "uuid-302", SpeedLimit: 50},
	}); err != nil {
		t.Fatal(err)
	}
	hook := core.NewTrafficHook(userMgr)

	srv, err := StartServer(Options{
		ListenAddr:          "127.0.0.1:0",
		RequireAuth:         true,
		AllowDynamicUsers:   true,
		AccountDynamicUsers: true,
		InboundTag:          "mieru-in",
	}, hook)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()
	ep := srv.Endpoint()
	if !ep.UserPassthrough {
		t.Fatal("expected Endpoint().UserPassthrough == true")
	}

	// 1. Unknown user must be rejected even with valid shared password.
	badConn, badStatus := dialSocks5WithCreds(t, srv.Addr(), "uuid-unknown", ep.Password)
	_ = badConn.Close()
	if badStatus == 0x00 {
		t.Fatal("expected unknown dynamic user to fail SOCKS5 auth")
	}

	// 2. Active user 301 echoes TCP + UDP and gets accurate per-UUID accounting under "mieru-in".
	tcpConn, status := dialSocks5WithCreds(t, srv.Addr(), "uuid-301", ep.Password)
	if status != 0x00 {
		t.Fatalf("uuid-301 tcp auth status = %d, want 0", status)
	}
	socks5Connect(t, tcpConn, tcpTarget)
	tcpMsg := []byte("dynamic-user-tcp-bytes")
	if _, err := tcpConn.Write(tcpMsg); err != nil {
		t.Fatal(err)
	}
	gotTCP := make([]byte, len(tcpMsg))
	if _, err := io.ReadFull(tcpConn, gotTCP); err != nil {
		t.Fatal(err)
	}
	if string(gotTCP) != string(tcpMsg) {
		t.Fatalf("tcp echo = %q, want %q", gotTCP, tcpMsg)
	}
	_ = tcpConn.Close()

	udpCtrl, status := dialSocks5WithCreds(t, srv.Addr(), "uuid-301", ep.Password)
	if status != 0x00 {
		t.Fatalf("uuid-301 udp auth status = %d, want 0", status)
	}
	relayAddr := socks5UDPAssociate(t, udpCtrl)
	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localUDP.Close()
	udpPayload := []byte("dynamic-user-udp-bytes")
	if _, err := localUDP.WriteToUDP(buildTestUDPDatagram(udpTarget, udpPayload), relayAddr); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 1024)
	_ = localUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := localUDP.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, hlen, err := parseSocks5UDPDatagram(rbuf[:n])
	if err != nil || string(rbuf[hlen:n]) != string(udpPayload) {
		t.Fatalf("udp echo mismatch: err=%v got=%q", err, rbuf[hlen:n])
	}
	_ = udpCtrl.Close()

	// Wait briefly for server goroutines to flush counter on close.
	wantBytes := int64(len(tcpMsg) + len(udpPayload))
	deadline := time.Now().Add(2 * time.Second)
	var gotStats [2]int64
	for time.Now().Before(deadline) {
		snap := hook.Snapshot(false)
		gotStats = snap["mieru-in"]["301"]
		if gotStats[0] == wantBytes && gotStats[1] == wantBytes {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gotStats != [2]int64{wantBytes, wantBytes} {
		t.Fatalf("snapshot[mieru-in][301] = %v, want [%d %d]", gotStats, wantBytes, wantBytes)
	}

	// 3. Instant active-session kick when user 301 is removed from UserManager.
	idleTCP, status := dialSocks5WithCreds(t, srv.Addr(), "uuid-301", ep.Password)
	if status != 0x00 {
		t.Fatalf("idleTCP auth status = %d", status)
	}
	defer idleTCP.Close()
	socks5Connect(t, idleTCP, tcpTarget)

	idleUDP, status := dialSocks5WithCreds(t, srv.Addr(), "uuid-301", ep.Password)
	if status != 0x00 {
		t.Fatalf("idleUDP auth status = %d", status)
	}
	defer idleUDP.Close()
	_ = socks5UDPAssociate(t, idleUDP)

	// Give the server handlers a moment to register Track() after sending replies.
	time.Sleep(30 * time.Millisecond)

	// Remove user 301 while keeping user 302.
	if err := userMgr.ApplyEngine(nil, []panelapi.User{
		{ID: 302, UUID: "uuid-302", SpeedLimit: 50},
	}); err != nil {
		t.Fatal(err)
	}

	// Both idle TCP and idle UDP sessions for user 301 must be kicked immediately.
	_ = idleTCP.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := idleTCP.Read(b[:]); err == nil {
		t.Fatal("expected kicked TCP connection to close immediately")
	}
	_ = idleUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := idleUDP.Read(b[:]); err == nil {
		t.Fatal("expected kicked UDP control connection to close immediately")
	}

	// Removed user 301 must fail new auth; active user 302 still succeeds.
	reDial, reStatus := dialSocks5WithCreds(t, srv.Addr(), "uuid-301", ep.Password)
	_ = reDial.Close()
	if reStatus == 0x00 {
		t.Fatal("expected deleted user uuid-301 to be rejected on new auth")
	}
	u302Conn, u302Status := dialSocks5WithCreds(t, srv.Addr(), "vless-node-2|uuid-302", ep.Password)
	if u302Status != 0x00 {
		_ = u302Conn.Close()
		t.Fatalf("expected active user vless-node-2|uuid-302 to authenticate, status=%d", u302Status)
	}
	socks5Connect(t, u302Conn, tcpTarget)
	multiMsg := []byte("multi-inbound-ok")
	if _, err := u302Conn.Write(multiMsg); err != nil {
		t.Fatal(err)
	}
	gotMulti := make([]byte, len(multiMsg))
	if _, err := io.ReadFull(u302Conn, gotMulti); err != nil {
		t.Fatal(err)
	}
	_ = u302Conn.Close()

	wantMulti := int64(len(multiMsg))
	multiDeadline := time.Now().Add(2 * time.Second)
	var gotMultiStats [2]int64
	for time.Now().Before(multiDeadline) {
		snap := hook.Snapshot(false)
		gotMultiStats = snap["vless-node-2"]["302"]
		if gotMultiStats[0] == wantMulti && gotMultiStats[1] == wantMulti {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gotMultiStats != [2]int64{wantMulti, wantMulti} {
		t.Fatalf("snapshot[vless-node-2][302] = %v, want [%d %d]", gotMultiStats, wantMulti, wantMulti)
	}
}

func TestChainedSOCKS5UpstreamTCPAndUDP(t *testing.T) {
	tcpTarget, udpTarget, cleanup := startEchoServers(t)
	defer cleanup()

	// Landing node SOCKS5 server B (direct to targets).
	srvB, err := StartServer(Options{
		ListenAddr:  "127.0.0.1:0",
		UpstreamURL: "direct",
		RequireAuth: true,
	}, nil)
	if err != nil {
		t.Fatalf("StartServer B: %v", err)
	}
	defer srvB.Close()
	epB := srvB.Endpoint()

	// Entry node shell SOCKS5 server A chained to landing node B.
	userMgr := core.NewUserManager(0)
	if err := userMgr.ApplyEngine(nil, []panelapi.User{
		{ID: 401, UUID: "uuid-401"},
	}); err != nil {
		t.Fatal(err)
	}
	hookA := core.NewTrafficHook(userMgr)
	srvA, err := StartServer(Options{
		ListenAddr:          "127.0.0.1:0",
		UpstreamURL:         "socks5://" + epB.Username + ":" + epB.Password + "@" + srvB.Addr(),
		RequireAuth:         true,
		AllowDynamicUsers:   true,
		AccountDynamicUsers: true,
		InboundTag:          "mieru-in",
	}, hookA)
	if err != nil {
		t.Fatalf("StartServer A: %v", err)
	}
	defer srvA.Close()
	epA := srvA.Endpoint()

	// 1. Chained TCP CONNECT: client -> srvA -> srvB -> tcpTarget.
	c1, status := dialSocks5WithCreds(t, srvA.Addr(), "uuid-401", epA.Password)
	if status != 0x00 {
		t.Fatalf("srvA tcp auth status = %d", status)
	}
	socks5Connect(t, c1, tcpTarget)
	tcpMsg := []byte("chained-tcp-hop-ok")
	if _, err := c1.Write(tcpMsg); err != nil {
		t.Fatal(err)
	}
	gotTCP := make([]byte, len(tcpMsg))
	if _, err := io.ReadFull(c1, gotTCP); err != nil {
		t.Fatal(err)
	}
	if string(gotTCP) != string(tcpMsg) {
		t.Fatalf("chained tcp echo = %q, want %q", gotTCP, tcpMsg)
	}
	_ = c1.Close()

	// 2. Chained UDP ASSOCIATE: client -> srvA -> srvB -> udpTarget.
	c2, status := dialSocks5WithCreds(t, srvA.Addr(), "uuid-401", epA.Password)
	if status != 0x00 {
		t.Fatalf("srvA udp auth status = %d", status)
	}
	defer c2.Close()
	relayA := socks5UDPAssociate(t, c2)

	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localUDP.Close()
	udpPayload := []byte("chained-udp-hop-ok")
	if _, err := localUDP.WriteToUDP(buildTestUDPDatagram(udpTarget, udpPayload), relayA); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 1024)
	_ = localUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := localUDP.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, hlen, err := parseSocks5UDPDatagram(rbuf[:n])
	if err != nil || string(rbuf[hlen:n]) != string(udpPayload) {
		t.Fatalf("chained udp echo mismatch: err=%v got=%q", err, rbuf[hlen:n])
	}

	// Verify entry node accounted traffic for user 401.
	wantBytes := int64(len(tcpMsg) + len(udpPayload))
	deadline := time.Now().Add(2 * time.Second)
	var gotStats [2]int64
	for time.Now().Before(deadline) {
		snap := hookA.Snapshot(false)
		gotStats = snap["mieru-in"]["401"]
		if gotStats[0] == wantBytes && gotStats[1] == wantBytes {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gotStats != [2]int64{wantBytes, wantBytes} {
		t.Fatalf("chained snapshot[mieru-in][401] = %v, want [%d %d]", gotStats, wantBytes, wantBytes)
	}
}

func TestInboundUpstreamsAndDynamicIsolation(t *testing.T) {
	mgr := core.NewUserManager(0)
	if err := mgr.ApplyEngineByInbound(nil, map[string][]panelapi.User{"first": {{ID: 1, UUID: "one"}}, "second": {{ID: 2, UUID: "two"}}}); err != nil {
		t.Fatal(err)
	}
	upstream, err := StartServer(Options{RequireAuth: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	s, err := StartServer(Options{RequireAuth: true, AllowDynamicUsers: true, AccountDynamicUsers: true}, core.NewTrafficHook(mgr))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ep := upstream.Endpoint()
	routes := map[string]string{"first": "socks5://" + ep.Username + ":" + ep.Password + "@" + upstream.Addr(), "second": "direct"}
	if err = s.SetInboundUpstreams(routes); err != nil {
		t.Fatal(err)
	}
	if err = s.SetInboundUpstreams(map[string]string{"first": "invalid"}); err == nil {
		t.Fatal("invalid route accepted")
	}
	if _, ok := s.upstreamFor("first").(*socks5Upstream); !ok {
		t.Fatal("lost previous route")
	}
	if _, ok := s.upstreamFor("second").(*directUpstream); !ok || s.upstreamFor("unknown") != s.defaultUpstream {
		t.Fatal("wrong fallback")
	}
	for _, bad := range []string{"second|1", "absent|1", "first|two"} {
		conn, rep := dialSocks5WithCreds(t, s.Addr(), bad, s.Endpoint().Password)
		conn.Close()
		if rep == 0 {
			t.Fatalf("accepted %s", bad)
		}
	}
	tcp, _, cleanup := startEchoServers(t)
	defer cleanup()
	for _, udp := range []bool{false, true} {
		conn, rep := dialSocks5WithCreds(t, s.Addr(), "first|1", s.Endpoint().Password)
		if rep != 0 {
			t.Fatal("authorized user rejected")
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if udp {
			socks5UDPAssociate(t, conn)
		} else {
			socks5Connect(t, conn, tcp)
			conn.Write([]byte("ok"))
			var echo [2]byte
			if _, err = io.ReadFull(conn, echo[:]); err != nil || string(echo[:]) != "ok" {
				t.Fatal("tcp echo failed")
			}
		}
		conn.Close()
	}
}

func TestChainedSOCKS5ErrorPassthroughAndNegativeCaches(t *testing.T) {
	origUDPTTL := socks5UDPNegativeCacheTTL
	origV6TTL := socks5IPv6NegativeCacheTTL
	origRetryTTL := socks5NegativeProbeRetryTTL
	socks5UDPNegativeCacheTTL = 120 * time.Millisecond
	socks5IPv6NegativeCacheTTL = 120 * time.Millisecond
	socks5NegativeProbeRetryTTL = 60 * time.Millisecond
	t.Cleanup(func() {
		socks5UDPNegativeCacheTTL = origUDPTTL
		socks5IPv6NegativeCacheTTL = origV6TTL
		socks5NegativeProbeRetryTTL = origRetryTTL
	})

	var allowUDP, allowV6 atomic.Bool
	var v6ReplyCode atomic.Int32
	v6ReplyCode.Store(int32(socks5RepNetUnreachable))
	var udpDials, connectDials atomic.Int32

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				cmd, host, _, err := readSocks5Request(conn)
				if err != nil {
					return
				}
				switch cmd {
				case socks5CmdUDPAssociate:
					udpDials.Add(1)
					if !allowUDP.Load() {
						_ = writeSocks5Reply(conn, socks5RepRulesetNotAllowed, net.IPv4zero, 0)
						return
					}
					_ = writeSocks5Reply(conn, socks5RepSuccess, net.IPv4(127, 0, 0, 1), 19999)
					var hold [1]byte
					_, _ = conn.Read(hold[:])
				case socks5CmdConnect:
					connectDials.Add(1)
					if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
						if allowV6.Load() {
							_ = writeSocks5Reply(conn, socks5RepSuccess, net.IPv4(127, 0, 0, 1), 443)
							return
						}
						_ = writeSocks5Reply(conn, byte(v6ReplyCode.Load()), net.IPv4zero, 0)
						return
					}
					_ = writeSocks5Reply(conn, socks5RepRulesetNotAllowed, net.IPv4zero, 0)
				}
			}(c)
		}
	}()

	srv, err := StartServer(Options{
		ListenAddr:  "127.0.0.1:0",
		UpstreamURL: "socks5://" + ln.Addr().String(),
		RequireAuth: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ep := srv.Endpoint()

	sendReq := func(req []byte) byte {
		t.Helper()
		c, st := dialSocks5WithCreds(t, srv.Addr(), ep.Username, ep.Password)
		if st != 0x00 {
			t.Fatalf("auth status = %d", st)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			t.Fatal(err)
		}
		return rep[1]
	}

	makeV6Req := func(ipStr string) []byte {
		ip := net.ParseIP(ipStr).To16()
		req := append([]byte{0x05, socks5CmdConnect, 0x00, socks5AtypIPv6}, ip...)
		return append(req, 0x01, 0xbb)
	}

	// 1. UDP negative cache: first rejection caches 0x07; second hits cache without upstream dial.
	udpReq := []byte{0x05, socks5CmdUDPAssociate, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if rep := sendReq(udpReq); rep != socks5RepCmdNotSupported {
		t.Fatalf("first UDP rep = 0x%02x, want 0x07", rep)
	}
	if rep := sendReq(udpReq); rep != socks5RepCmdNotSupported {
		t.Fatalf("cached UDP rep = 0x%02x, want 0x07", rep)
	}
	if got := udpDials.Load(); got != 1 {
		t.Fatalf("expected 1 upstream UDP dial during cache window, got %d", got)
	}

	// After TTL expires, foreground call stays non-blocking (0x07) while kicking off async re-probe;
	// once async probe completes with UDP enabled, the next call succeeds (0x00).
	allowUDP.Store(true)
	time.Sleep(150 * time.Millisecond)
	if rep := sendReq(udpReq); rep != socks5RepCmdNotSupported {
		t.Fatalf("stale-while-revalidate UDP rep = 0x%02x, want immediate 0x07", rep)
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && udpDials.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	// Brief yield for probe goroutine to clear cache flag.
	time.Sleep(25 * time.Millisecond)
	if rep := sendReq(udpReq); rep != socks5RepSuccess {
		t.Fatalf("recovered UDP rep = 0x%02x, want 0x00", rep)
	}
	if got := udpDials.Load(); got != 3 {
		t.Fatalf("expected 3 upstream UDP dials (initial + async probe + recovered), got %d", got)
	}

	// 2. IPv6 negative cache with two-prefix guard against single-destination false positives:
	//    - Two 0x03 failures in the SAME /32 prefix (2606:4700::/32) must NOT activate global cache.
	//    - Non-global IPv6 (fc00::1) must NEVER poison global cache.
	v6CF1 := makeV6Req("2606:4700:4700::1111")
	v6CF2 := makeV6Req("2606:4700:4700::1001")
	v6Priv := makeV6Req("fc00::1")
	v6Google := makeV6Req("2001:4860:4860::8888")
	v6Quad9 := makeV6Req("2620:fe::fe")

	if rep := sendReq(v6Priv); rep != socks5RepNetUnreachable {
		t.Fatalf("private IPv6 rep = 0x%02x, want 0x03", rep)
	}
	if rep := sendReq(v6CF1); rep != socks5RepNetUnreachable {
		t.Fatalf("IPv6 prefix1 #1 rep = 0x%02x, want 0x03", rep)
	}
	if rep := sendReq(v6CF2); rep != socks5RepNetUnreachable {
		t.Fatalf("IPv6 prefix1 #2 rep = 0x%02x, want 0x03", rep)
	}
	if got := connectDials.Load(); got != 3 {
		t.Fatalf("same /32 prefix should not trigger cache yet: dials=%d, want 3", got)
	}

	// Second distinct /32 global prefix (2001:4860::/32) confirms upstream lacks IPv6 and activates cache.
	if rep := sendReq(v6Google); rep != socks5RepNetUnreachable {
		t.Fatalf("IPv6 prefix2 rep = 0x%02x, want 0x03", rep)
	}
	if got := connectDials.Load(); got != 4 {
		t.Fatalf("dials after 2nd prefix = %d, want 4", got)
	}

	// Subsequent IPv6 request (even a third prefix!) fast-fails locally with 0x03 without dialing upstream.
	if rep := sendReq(v6Quad9); rep != socks5RepNetUnreachable {
		t.Fatalf("cached IPv6 rep = 0x%02x, want 0x03", rep)
	}
	if got := connectDials.Load(); got != 4 {
		t.Fatalf("cached IPv6 must not dial upstream: dials=%d, want 4", got)
	}

	// Domain and IPv4 CONNECT requests are completely unaffected by the IPv6 cache.
	domReq := append([]byte{0x05, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len("blocked.test"))}, []byte("blocked.test")...)
	domReq = append(domReq, 0x01, 0xbb)
	if rep := sendReq(domReq); rep != socks5RepRulesetNotAllowed {
		t.Fatalf("domain CONNECT rep = 0x%02x, want 0x02", rep)
	}
	if got := connectDials.Load(); got != 5 {
		t.Fatalf("domain CONNECT must still reach upstream: dials=%d, want 5", got)
	}

	// After IPv6 TTL expires, foreground call still returns 0x03 immediately while async probe detects recovery.
	allowV6.Store(true)
	time.Sleep(150 * time.Millisecond)
	if rep := sendReq(v6Quad9); rep != socks5RepNetUnreachable {
		t.Fatalf("stale-while-revalidate IPv6 rep = 0x%02x, want immediate 0x03", rep)
	}
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && connectDials.Load() < 6 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	if rep := sendReq(v6Quad9); rep != socks5RepSuccess {
		t.Fatalf("recovered IPv6 rep = 0x%02x, want 0x00", rep)
	}
	if got := connectDials.Load(); got != 7 {
		t.Fatalf("expected 7 total CONNECT dials after async IPv6 recovery, got %d", got)
	}

	// 3. Explicit 0x08 (ATYP not supported) activates IPv6 cache immediately on first call.
	allowV6.Store(false)
	v6ReplyCode.Store(int32(socks5RepAtypNotSupported))
	if rep := sendReq(v6CF1); rep != socks5RepAtypNotSupported {
		t.Fatalf("IPv6 0x08 rep = 0x%02x, want 0x08", rep)
	}
	if rep := sendReq(v6Google); rep != socks5RepNetUnreachable {
		t.Fatalf("cached IPv6 after 0x08 rep = 0x%02x, want 0x03", rep)
	}
	if got := connectDials.Load(); got != 8 {
		t.Fatalf("0x08 must cache immediately on first call: dials=%d, want 8", got)
	}
}
