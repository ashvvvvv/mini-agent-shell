package egress

import (
	"encoding/binary"
	"io"
	"net"
	"testing"

	"mini-agent-shell/core"
)

func TestLocalSOCKS5TCPAndUDPEgress(t *testing.T) {
	// Start TCP echo target.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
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

	// Start UDP echo target.
	udpTargetConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTargetConn.Close()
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

	// Helper to dial + authenticate to SOCKS5 server.
	dialAuthed := func() net.Conn {
		c, err := net.Dial("tcp", srv.Addr())
		if err != nil {
			t.Fatalf("dial socks5: %v", err)
		}
		if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			t.Fatal(err)
		}
		var methodResp [2]byte
		if _, err := io.ReadFull(c, methodResp[:]); err != nil || methodResp[1] != 0x02 {
			t.Fatalf("unexpected methodResp: %v, err=%v", methodResp, err)
		}
		authBuf := append([]byte{0x01, byte(len(ep.Username))}, []byte(ep.Username)...)
		authBuf = append(authBuf, byte(len(ep.Password)))
		authBuf = append(authBuf, []byte(ep.Password)...)
		if _, err := c.Write(authBuf); err != nil {
			t.Fatal(err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[1] != 0x00 {
			t.Fatalf("unexpected authResp: %v, err=%v", authResp, err)
		}
		return c
	}

	// 1. Test TCP CONNECT.
	c1 := dialAuthed()
	defer c1.Close()
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(tcpTarget.Port >> 8), byte(tcpTarget.Port)}
	if _, err := c1.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c1, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("connect reply failed: %v err=%v", rep, err)
	}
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
	c2 := dialAuthed()
	defer c2.Close()
	udpReq := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := c2.Write(udpReq); err != nil {
		t.Fatal(err)
	}
	var udpRep [10]byte
	if _, err := io.ReadFull(c2, udpRep[:]); err != nil || udpRep[1] != 0x00 {
		t.Fatalf("udp associate reply failed: %v err=%v", udpRep, err)
	}
	relayPort := int(binary.BigEndian.Uint16(udpRep[8:10]))
	relayAddr := &net.UDPAddr{IP: net.IP(udpRep[4:8]), Port: relayPort}

	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localUDP.Close()

	udpPayload := []byte("hello-egress-udp")
	dgram := append(buildSocks5UDPHeader(udpTarget), udpPayload...)
	if _, err := localUDP.WriteToUDP(dgram, relayAddr); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 1024)
	n, _, err := localUDP.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	_, _, hlen, err := parseSocks5UDPDatagram(rbuf[:n])
	if err != nil {
		t.Fatalf("parse reply datagram: %v", err)
	}
	if string(rbuf[hlen:n]) != string(udpPayload) {
		t.Fatalf("udp echo = %q, want %q", rbuf[hlen:n], udpPayload)
	}
}
