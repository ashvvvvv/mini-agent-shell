package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mini-agent-shell/core"
)

// startTestSSServer runs a minimal standard Shadowsocks AEAD TCP + UDP server
// for verifying native ssUpstream framing, chunking, half-close, and UDP relay.
func startTestSSServer(t *testing.T, method, password string) (string, func()) {
	t.Helper()
	spec := lookupSSCipher(method)
	if spec == nil {
		t.Fatalf("unsupported test ss cipher %q", method)
	}
	masterKey := evpBytesToKey(password, spec.keySize)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test ss tcp: %v", err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("listen test ss udp: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// TCP server loop
	go func() {
		defer wg.Done()
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				serveTestSSTCP(conn, spec, masterKey)
			}(c)
		}
	}()

	// UDP server loop
	go func() {
		defer wg.Done()
		serveTestSSUDP(udpConn, spec, masterKey)
	}()

	stop := func() {
		_ = tcpLn.Close()
		_ = udpConn.Close()
		wg.Wait()
	}
	return fmt.Sprintf("127.0.0.1:%d", port), stop
}

func serveTestSSTCP(client net.Conn, spec *ssCipherSpec, masterKey []byte) {
	salt := make([]byte, spec.saltSize)
	if _, err := io.ReadFull(client, salt); err != nil {
		return
	}
	rAEAD, err := deriveSSAEAD(spec, masterKey, salt)
	if err != nil {
		return
	}
	sc := &ssTCPConn{
		conn:      client,
		spec:      spec,
		masterKey: masterKey,
		readAEAD:  rAEAD,
	}

	// Read target address header from the decrypted stream.
	var atyp [1]byte
	if _, err := io.ReadFull(sc, atyp[:]); err != nil {
		return
	}
	dstHost, dstPort, err := readSocks5Addr(sc, atyp[0])
	if err != nil {
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)), 5*time.Second)
	if err != nil {
		return
	}
	defer target.Close()

	// Initialize server -> client write AEAD and emit salt immediately.
	wSalt := make([]byte, spec.saltSize)
	if _, err := rand.Read(wSalt); err != nil {
		return
	}
	wAEAD, err := deriveSSAEAD(spec, masterKey, wSalt)
	if err != nil {
		return
	}
	if _, err := writeFull(client, wSalt); err != nil {
		return
	}
	sc.writeAEAD = wAEAD

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(target, sc)
		closeWrite(target)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(sc, target)
		closeWrite(client)
	}()
	wg.Wait()
}

func serveTestSSUDP(conn *net.UDPConn, spec *ssCipherSpec, masterKey []byte) {
	buf := make([]byte, 65536)
	outBuf := make([]byte, 65536)
	var zeroNonce [ssNonceSize]byte
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < spec.saltSize+ssTagSize+7 {
			continue
		}
		aead, err := deriveSSAEAD(spec, masterKey, buf[:spec.saltSize])
		if err != nil {
			continue
		}
		plain, err := aead.Open(nil, zeroNonce[:], buf[spec.saltSize:n], nil)
		if err != nil {
			continue
		}
		pkt := append([]byte{0, 0, 0}, plain...)
		dstIP, dstDomain, dstPort, hdrLen, err := parseSocks5UDPDatagram(pkt)
		if err != nil {
			continue
		}
		var targetAddr *net.UDPAddr
		if len(dstIP) > 0 {
			targetAddr = &net.UDPAddr{IP: dstIP, Port: dstPort}
		} else {
			targetAddr, err = resolveUDPAddr(context.Background(), dstDomain, dstPort)
			if err != nil {
				continue
			}
		}
		relay, err := net.DialUDP("udp", nil, targetAddr)
		if err != nil {
			continue
		}
		_ = relay.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = relay.Write(pkt[hdrLen:])
		rn, err := relay.Read(outBuf[10:])
		_ = relay.Close()
		if err != nil {
			continue
		}
		// Build reply [ATYP][IPv4][PORT][PAYLOAD]
		ip4 := targetAddr.IP.To4()
		if ip4 == nil {
			continue
		}
		outBuf[3] = socks5AtypIPv4
		copy(outBuf[4:8], ip4)
		binary.BigEndian.PutUint16(outBuf[8:10], uint16(targetAddr.Port))
		respPlain := outBuf[3 : 10+rn]

		wSalt := make([]byte, spec.saltSize)
		_, _ = rand.Read(wSalt)
		wAEAD, err := deriveSSAEAD(spec, masterKey, wSalt)
		if err != nil {
			continue
		}
		enc := make([]byte, 0, len(wSalt)+len(respPlain)+ssTagSize)
		enc = append(enc, wSalt...)
		enc = wAEAD.Seal(enc, zeroNonce[:], respPlain, nil)
		_, _ = conn.WriteToUDP(enc, clientAddr)
	}
}

func TestParseSSUpstreamVariants(t *testing.T) {
	if !IsNativeSSMethod("aes-128-gcm") || !IsNativeSSMethod("AEAD_AES_256_GCM") || !IsNativeSSMethod("chacha20-ietf-poly1305") {
		t.Fatal("expected standard AEAD ciphers to be supported")
	}
	if IsNativeSSMethod("2022-blake3-aes-128-gcm") || IsNativeSSMethod("rc4-md5") {
		t.Fatal("unexpected native support for non-AEAD/SS2022 cipher")
	}

	valid := []string{
		"ss://aes-128-gcm:p%40ss%3Aword@127.0.0.1:8388",
		"ss://AEAD_AES_256_GCM:secret@example.com:443",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:my:secret:pw")) + "@[::1]:8388",
	}
	for _, raw := range valid {
		if _, err := ParseUpstream(raw); err != nil {
			t.Fatalf("ParseUpstream(%q) failed: %v", raw, err)
		}
	}

	invalid := []string{
		"ss://2022-blake3-aes-128-gcm:key@127.0.0.1:8388",
		"ss://aes-128-gcm:pw@127.0.0.1:8388?plugin=obfs-local",
		"ss://aes-128-gcm:@127.0.0.1:8388",
		"ss://127.0.0.1:8388",
		"ss://aes-128-gcm:pw@127.0.0.1",
	}
	for _, raw := range invalid {
		if _, err := ParseUpstream(raw); err == nil {
			t.Fatalf("ParseUpstream(%q) should have failed", raw)
		}
	}
}

func TestSSUpstreamTCPAllCiphersAndEdgeCases(t *testing.T) {
	// 1. Echo server that reads until EOF then replies with exact payload (tests half-close & multi-chunk > 64 KiB).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = writeFull(conn, data)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	// 2. Server-first banner server (like SSH/SMTP) to ensure 0-RTT DialTCP sends target address immediately.
	bannerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bannerLn.Close()
	go func() {
		for {
			c, err := bannerLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-TestBanner\r\n"))
			}(c)
		}
	}()
	bannerPort := bannerLn.Addr().(*net.TCPAddr).Port

	payload := make([]byte, 96*1024+777) // crosses multiple 0x3FFF (16383) chunks
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	for _, method := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			password := "p@ss:word/" + method
			ssAddr, stop := startTestSSServer(t, method, password)
			defer stop()

			u := url.URL{
				Scheme: "ss",
				User:   url.UserPassword(method, password),
				Host:   ssAddr,
			}
			up, err := ParseUpstream(u.String())
			if err != nil {
				t.Fatalf("ParseUpstream: %v", err)
			}

			// Multi-chunk + CloseWrite half-close integrity check.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := up.DialTCP(ctx, "127.0.0.1", echoPort)
			if err != nil {
				t.Fatalf("DialTCP echo: %v", err)
			}
			if _, err := writeFull(conn, payload); err != nil {
				_ = conn.Close()
				t.Fatalf("write payload: %v", err)
			}
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				_ = conn.Close()
				t.Fatalf("CloseWrite: %v", err)
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
			}

			// Server-first banner check (reads before writing any app data).
			bConn, err := up.DialTCP(ctx, "127.0.0.1", bannerPort)
			if err != nil {
				t.Fatalf("DialTCP banner: %v", err)
			}
			_ = bConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			banner, err := io.ReadAll(bConn)
			_ = bConn.Close()
			if err != nil {
				t.Fatalf("read banner: %v", err)
			}
			if string(banner) != "SSH-2.0-TestBanner\r\n" {
				t.Fatalf("unexpected banner: %q", string(banner))
			}
		})
	}
}

func TestSSUpstreamUDPAndGarbageRejection(t *testing.T) {
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	targetPort := udpTarget.LocalAddr().(*net.UDPAddr).Port

	for _, method := range []string{"aes-128-gcm", "chacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			password := "udp-secret-" + method
			ssAddr, stop := startTestSSServer(t, method, password)
			defer stop()

			u := url.URL{
				Scheme: "ss",
				User:   url.UserPassword(method, password),
				Host:   ssAddr,
			}
			up, err := ParseUpstream(u.String())
			if err != nil {
				t.Fatal(err)
			}

			relay, err := up.OpenUDP(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()

			// Inject a forged/corrupted packet into the relay's local UDP socket before
			// sending the real packet; RecvFrom must silently drop it and return the valid reply.
			ssRelay := relay.(*ssUDPRelay)
			attacker, err := net.DialUDP("udp", nil, ssRelay.conn.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = attacker.Write([]byte("short-garbage"))
			_, _ = attacker.Write(bytes.Repeat([]byte{0xAB}, 96))
			_ = attacker.Close()

			pkt := make([]byte, 10+len("hello-udp"))
			pkt[3] = socks5AtypIPv4
			copy(pkt[4:8], net.IPv4(127, 0, 0, 1).To4())
			binary.BigEndian.PutUint16(pkt[8:10], uint16(targetPort))
			copy(pkt[10:], "hello-udp")

			written, err := relay.SendTo(context.Background(), net.IPv4(127, 0, 0, 1), "", targetPort, pkt, 10)
			if err != nil || written != len("hello-udp") {
				t.Fatalf("SendTo: written=%d err=%v", written, err)
			}

			_ = relay.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 4096)
			start, end, payloadLen, err := relay.RecvFrom(buf)
			if err != nil {
				t.Fatalf("RecvFrom: %v", err)
			}
			_, _, rPort, hdrLen, err := parseSocks5UDPDatagram(buf[start:end])
			if err != nil {
				t.Fatalf("parse reply: %v", err)
			}
			body := string(buf[start+hdrLen : end])
			if rPort != targetPort || payloadLen != len("echo:hello-udp") || body != "echo:hello-udp" {
				t.Fatalf("unexpected udp reply: port=%d payloadLen=%d body=%q", rPort, payloadLen, body)
			}
		})
	}
}

func TestEgressServerWithNativeSSUpstream(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	ssAddr, stopSS := startTestSSServer(t, "aes-128-gcm", "chain-secret")
	defer stopSS()

	um := core.NewUserManager(0)
	hook := core.NewTrafficHook(um)
	srv, err := StartServer(Options{
		ListenAddr:     "127.0.0.1:0",
		UpstreamURL:    "ss://aes-128-gcm:chain-secret@" + ssAddr,
		RequireAuth:    true,
		Username:       "u",
		Password:       "p",
		InboundTag:     "vless-1-in",
		AccountTraffic: true,
	}, hook)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, err := ParseUpstream(fmt.Sprintf("socks5://u:p@%s", srv.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.DialTCP(context.Background(), "127.0.0.1", echoPort)
	if err != nil {
		t.Fatalf("socks5 -> native ss dial failed: %v", err)
	}
	msg := strings.Repeat("native-ss-through-egress-", 2000)
	go func() {
		_, _ = writeFull(conn, []byte(msg))
		closeWrite(conn)
	}()
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read echoed data: %v", err)
	}
	if string(got) != msg {
		t.Fatalf("mismatch: got %d bytes, want %d bytes", len(got), len(msg))
	}
}

func TestSSUpstreamRealSingboxInterop(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("MINI_AGENT_TEST_SINGBOX_BIN"))
	if bin == "" {
		t.Skip("set MINI_AGENT_TEST_SINGBOX_BIN to run live sing-box SS AEAD interop test")
	}

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = writeFull(conn, data)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(append([]byte("sb-udp:"), buf[:n]...), from)
		}
	}()
	udpPort := udpTarget.LocalAddr().(*net.UDPAddr).Port

	payload := make([]byte, 72*1024+321)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	for _, method := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			probeLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ssPort := probeLn.Addr().(*net.TCPAddr).Port
			_ = probeLn.Close()

			password := "interop-p@ss-" + method
			cfgPath := filepath.Join(t.TempDir(), "sb-ss.json")
			cfg := fmt.Sprintf(`{
  "log": {"level": "error"},
  "inbounds": [{
    "type": "shadowsocks",
    "tag": "ss-in",
    "listen": "127.0.0.1",
    "listen_port": %d,
    "method": %q,
    "password": %q
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}`, ssPort, method, password)
			if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(bin, "run", "-c", cfgPath)
			if err := cmd.Start(); err != nil {
				t.Fatalf("start sing-box: %v", err)
			}
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			})

			// Wait for sing-box SS listener to bind.
			ssAddr := fmt.Sprintf("127.0.0.1:%d", ssPort)
			ready := false
			for range 40 {
				if c, err := net.DialTimeout("tcp", ssAddr, 100*time.Millisecond); err == nil {
					_ = c.Close()
					ready = true
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !ready {
				t.Fatalf("sing-box did not open %s in time", ssAddr)
			}

			u := url.URL{
				Scheme: "ss",
				User:   url.UserPassword(method, password),
				Host:   ssAddr,
			}
			up, err := ParseUpstream(u.String())
			if err != nil {
				t.Fatal(err)
			}

			// 1) TCP multi-chunk + half-close test against real sing-box.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := up.DialTCP(ctx, "127.0.0.1", echoPort)
			if err != nil {
				t.Fatalf("DialTCP: %v", err)
			}
			if _, err := writeFull(conn, payload); err != nil {
				_ = conn.Close()
				t.Fatalf("write: %v", err)
			}
			_ = conn.(interface{ CloseWrite() error }).CloseWrite()
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("TCP interop mismatch: got %d want %d", len(got), len(payload))
			}

			// 2) UDP test against real sing-box.
			relay, err := up.OpenUDP(ctx)
			if err != nil {
				t.Fatalf("OpenUDP: %v", err)
			}
			defer relay.Close()

			pkt := make([]byte, 10+len("ping-singbox"))
			pkt[3] = socks5AtypIPv4
			copy(pkt[4:8], net.IPv4(127, 0, 0, 1).To4())
			binary.BigEndian.PutUint16(pkt[8:10], uint16(udpPort))
			copy(pkt[10:], "ping-singbox")
			if _, err := relay.SendTo(ctx, net.IPv4(127, 0, 0, 1), "", udpPort, pkt, 10); err != nil {
				t.Fatalf("SendTo: %v", err)
			}
			_ = relay.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 4096)
			start, end, _, err := relay.RecvFrom(buf)
			if err != nil {
				t.Fatalf("RecvFrom: %v", err)
			}
			_, _, _, hdrLen, err := parseSocks5UDPDatagram(buf[start:end])
			if err != nil {
				t.Fatalf("parse reply: %v", err)
			}
			if string(buf[start+hdrLen:end]) != "sb-udp:ping-singbox" {
				t.Fatalf("UDP interop mismatch: %q", string(buf[start+hdrLen:end]))
			}
		})
	}
}
