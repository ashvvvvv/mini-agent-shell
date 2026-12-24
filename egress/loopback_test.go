package egress

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"
)

type stubAddrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c stubAddrConn) LocalAddr() net.Addr  { return c.local }
func (c stubAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestIsLoopbackHelpers(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:1080", true},
		{"127.0.0.2:43051", true},
		{"127.255.255.254:80", true},
		{"[::1]:1080", true},
		{"[::1%lo]:1080", true},
		{"[::1%]:1080", false},
		{"127.0.0.1%lo:1080", false},
		{"[::ffff:127.0.0.1]:1080", true},
		{"[::ffff:1.2.3.4]:443", false},
		{"localhost:1080", true},
		{"LOCALHOST:1080", true},
		{"localhost.:1080", true},
		{"LOCALHOST.:1080", true},
		{"localhost..:1080", false},
		{"0.0.0.0:1080", false},
		{"[::]:1080", false},
		{":1080", false},
		{"10.0.0.1:1080", false},
		{"172.16.4.248:50301", false},
		{"192.168.1.1:1080", false},
		{"1.1.1.1:443", false},
		{"[2606:4700::1111]:443", false},
		{"example.com:1080", false},
		{"", false},
		{"127.0.0.1", false},
	}
	for _, tc := range cases {
		if got := isLoopbackHostPort(tc.addr); got != tc.want {
			t.Errorf("isLoopbackHostPort(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}

	addrCases := []struct {
		name string
		addr net.Addr
		want bool
	}{
		{"ipv4-4byte-loopback", &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 1234}, true},
		{"ipv4-mapped-loopback-netIPv4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}, true},
		{"ipv4-mapped-loopback-16byte", &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 1234}, true},
		{"ipv6-loopback", &net.TCPAddr{IP: net.IPv6loopback, Port: 1234}, true},
		{"ipv4-mapped-wan-16byte", &net.TCPAddr{IP: net.ParseIP("::ffff:1.2.3.4"), Port: 443}, false},
		{"ipv4-lan", &net.TCPAddr{IP: net.IPv4(172, 16, 4, 248), Port: 1234}, false},
		{"ipv4-4byte-wan", &net.TCPAddr{IP: net.IP{1, 2, 3, 4}, Port: 443}, false},
		{"nil-ip-tcpaddr", &net.TCPAddr{Port: 1234}, false},
		{"typed-nil-tcpaddr", (*net.TCPAddr)(nil), false},
		{"nil-addr", nil, false},
	}
	for _, tc := range addrCases {
		if got := isLoopbackAddr(tc.addr); got != tc.want {
			t.Errorf("isLoopbackAddr(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	lo4 := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1000}
	lo6 := &net.TCPAddr{IP: net.IPv6loopback, Port: 2000}
	loMapped := &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 3000}
	wan4 := &net.TCPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 443}
	wanMapped := &net.TCPAddr{IP: net.ParseIP("::ffff:1.2.3.4"), Port: 443}
	lan4 := &net.TCPAddr{IP: net.IPv4(172, 16, 4, 248), Port: 50301}

	connCases := []struct {
		name string
		conn net.Conn
		want bool
	}{
		{"nil-conn", nil, false},
		{"loopback-v4-pair", stubAddrConn{local: lo4, remote: lo4}, true},
		{"loopback-v6-pair", stubAddrConn{local: lo6, remote: lo6}, true},
		{"loopback-mapped-pair", stubAddrConn{local: loMapped, remote: lo4}, true},
		{"mixed-local-loopback-remote-wan", stubAddrConn{local: lo4, remote: wan4}, false},
		{"mixed-local-lan-remote-loopback", stubAddrConn{local: lan4, remote: lo4}, false},
		{"mixed-local-loopback-remote-mapped-wan", stubAddrConn{local: lo6, remote: wanMapped}, false},
		{"both-non-loopback", stubAddrConn{local: lan4, remote: wan4}, false},
		{"nil-local-addr", stubAddrConn{local: nil, remote: lo4}, false},
		{"nil-remote-addr", stubAddrConn{local: lo4, remote: nil}, false},
	}
	for _, tc := range connCases {
		if got := isLoopbackConn(tc.conn); got != tc.want {
			t.Errorf("isLoopbackConn(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestLoopbackTuningChainedTransferIntegrity(t *testing.T) {
	tcpTarget, _, cleanup := startEchoServers(t)
	defer cleanup()

	upSrv, err := StartServer(Options{
		ListenAddr:  "127.0.0.1:0",
		RequireAuth: true,
		Username:    "up",
		Password:    "pw",
	}, nil)
	if err != nil {
		t.Fatalf("StartServer upstream: %v", err)
	}
	defer upSrv.Close()

	srv, err := StartServer(Options{
		ListenAddr:  "127.0.0.1:0",
		UpstreamURL: "socks5://up:pw@" + upSrv.Addr(),
		RequireAuth: true,
	}, nil)
	if err != nil {
		t.Fatalf("StartServer frontend: %v", err)
	}
	defer srv.Close()

	ep := srv.Endpoint()
	c, status := dialSocks5WithCreds(t, srv.Addr(), ep.Username, ep.Password)
	if status != 0 {
		t.Fatalf("auth status = %d", status)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	socks5Connect(t, c, tcpTarget)

	// Stream 2 MiB (16x the 128 KiB loopback buffer cap) through two loopback hops.
	payload := bytes.Repeat([]byte("0123456789abcdef"), (2<<20)/16)
	wantHash := sha256.Sum256(payload)

	writeErr := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if gotHash := sha256.Sum256(got); gotHash != wantHash {
		t.Fatalf("payload checksum mismatch after chained loopback transfer")
	}
}
