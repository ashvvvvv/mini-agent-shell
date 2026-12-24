//go:build linux

package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type spyRawConn struct {
	called bool
	err    error
}

func (s *spyRawConn) Control(fn func(fd uintptr)) error {
	s.called = true
	return s.err
}

func (s *spyRawConn) Read(func(fd uintptr) bool) error  { return nil }
func (s *spyRawConn) Write(func(fd uintptr) bool) error { return nil }

type acceptResult struct {
	conn *net.TCPConn
	err  error
}

func acceptAsync(ln net.Listener) <-chan acceptResult {
	ch := make(chan acceptResult, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- acceptResult{err: err}
			return
		}
		tc, ok := c.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			ch <- acceptResult{err: fmt.Errorf("unexpected accepted conn type %T", c)}
			return
		}
		ch <- acceptResult{conn: tc}
	}()
	return ch
}

func readTCPSockopts(t *testing.T, tc *net.TCPConn) (sndbuf, rcvbuf, notsent int) {
	t.Helper()
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var e1, e2, e3 error
	if err := raw.Control(func(fd uintptr) {
		sndbuf, e1 = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
		rcvbuf, e2 = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		notsent, e3 = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if e1 != nil || e2 != nil || e3 != nil {
		t.Fatalf("getsockopt errors: snd=%v rcv=%v notsent=%v", e1, e2, e3)
	}
	return sndbuf, rcvbuf, notsent
}

// expectedLinuxSockBuf computes the exact doubled kernel buffer size for
// SO_SNDBUF/SO_RCVBUF: 2 * min(requested, sysctl_max). When the doubled target
// is below minGuard (conservative bound above Linux SOCK_MIN_SNDBUF/RCVBUF,
// which depend on sizeof(struct sk_buff)), exact is false.
func expectedLinuxSockBuf(t *testing.T, sysctlPath string, requested, minGuard int) (want int, exact bool) {
	t.Helper()
	b, err := os.ReadFile(sysctlPath)
	if err != nil {
		t.Fatalf("read %s: %v", sysctlPath, err)
	}
	raw := strings.TrimSpace(string(b))
	maxVal, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("parse %s (%q): %v", sysctlPath, raw, err)
	}
	clamped := requested
	if maxVal > 0 && maxVal < clamped {
		clamped = maxVal
	}
	want = 2 * clamped
	return want, want >= minGuard
}

func assertTunedTCPBufs(t *testing.T, name string, tc *net.TCPConn) int {
	t.Helper()
	const (
		minSndGuard = 8192 // conservative upper bound on Linux SOCK_MIN_SNDBUF (~4608)
		minRcvGuard = 4096 // conservative upper bound on Linux SOCK_MIN_RCVBUF (~2304)
	)
	wantSnd, exactSnd := expectedLinuxSockBuf(t, "/proc/sys/net/core/wmem_max", loopbackTCPBufBytes, minSndGuard)
	wantRcv, exactRcv := expectedLinuxSockBuf(t, "/proc/sys/net/core/rmem_max", loopbackTCPBufBytes, minRcvGuard)

	snd, rcv, notsent := readTCPSockopts(t, tc)
	if exactSnd {
		if snd != wantSnd {
			t.Errorf("%s SO_SNDBUF = %d, want %d", name, snd, wantSnd)
		}
	} else if snd < wantSnd || snd > minSndGuard {
		t.Errorf("%s SO_SNDBUF = %d, want in [%d, %d]", name, snd, wantSnd, minSndGuard)
	}
	if exactRcv {
		if rcv != wantRcv {
			t.Errorf("%s SO_RCVBUF = %d, want %d", name, rcv, wantRcv)
		}
	} else if rcv < wantRcv || rcv > minRcvGuard {
		t.Errorf("%s SO_RCVBUF = %d, want in [%d, %d]", name, rcv, wantRcv, minRcvGuard)
	}
	return notsent
}

func assertTunedTCPSockopts(t *testing.T, name string, tc *net.TCPConn) {
	t.Helper()
	notsent := assertTunedTCPBufs(t, name, tc)
	if notsent != loopbackTCPNotsentLowat {
		t.Errorf("%s TCP_NOTSENT_LOWAT = %d, want %d", name, notsent, loopbackTCPNotsentLowat)
	}
}

func TestLoopbackTCPControlOnlyTunesLoopbackTCP(t *testing.T) {
	cases := []struct {
		network    string
		address    string
		wantCalled bool
	}{
		{"tcp4", "127.0.0.1:43051", true},
		{"tcp6", "[::1]:43051", true},
		{"tcp6", "[::ffff:127.0.0.1]:43051", true},
		{"tcp6", "[::ffff:1.2.3.4]:443", false},
		{"tcp6", "[::1%]:43051", false},
		{"udp4", "127.0.0.1:53", false},
		{"tcp4", "0.0.0.0:1080", false},
		{"tcp6", "[::]:1080", false},
		{"tcp4", "172.16.4.248:50301", false},
		{"tcp4", "1.1.1.1:443", false},
		{"tcp6", "[2606:4700::1111]:443", false},
	}
	for _, tc := range cases {
		spy := &spyRawConn{}
		if err := loopbackTCPControl(tc.network, tc.address, spy); err != nil {
			t.Fatalf("loopbackTCPControl(%q, %q) err = %v", tc.network, tc.address, err)
		}
		if spy.called != tc.wantCalled {
			t.Errorf("loopbackTCPControl(%q, %q) called=%v, want %v", tc.network, tc.address, spy.called, tc.wantCalled)
		}
	}
}

func TestTuneLoopbackRawConnErrors(t *testing.T) {
	if err := tuneLoopbackRawConn(nil); err != nil {
		t.Fatalf("tuneLoopbackRawConn(nil) = %v, want nil", err)
	}
	wantErr := errors.New("control failed")
	spy := &spyRawConn{err: wantErr}
	if err := tuneLoopbackRawConn(spy); !errors.Is(err, wantErr) {
		t.Fatalf("tuneLoopbackRawConn(errSpy) = %v, want %v", err, wantErr)
	}
	// loopbackTCPControl remains best-effort even if RawConn.Control fails.
	if err := loopbackTCPControl("tcp4", "127.0.0.1:43051", spy); err != nil {
		t.Fatalf("loopbackTCPControl should be best-effort, got err = %v", err)
	}
}

func TestLoopbackSockoptsAppliedOnListenerAndDialer(t *testing.T) {
	// 1. Verify listener Control applies and Linux inherits onto accepted socket.
	lc := net.ListenConfig{Control: loopbackTCPControl}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	acceptedCh := acceptAsync(ln)

	// 2. Verify dialer Control applies on dialed loopback socket.
	d := net.Dialer{Control: loopbackTCPControl}
	cli, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.Close()

	res := <-acceptedCh
	if res.err != nil {
		t.Fatalf("accept: %v", res.err)
	}
	srv := res.conn
	defer srv.Close()

	// 1a. Verify ListenConfig.Control locks SO_SNDBUF/SO_RCVBUF pre-SYN-ACK and
	// Linux inherits them onto the accepted socket. Do not assume accept(2)
	// inherits TCP_NOTSENT_LOWAT here: Linux kernels before ~6.15 (including
	// 6.8/6.11/6.12) reset child tp->notsent_lowat to UINT_MAX (-1).
	assertTunedTCPBufs(t, "accepted-pre-tune", srv)

	// 1b. Mirror Server.acceptLoop: post-accept tuneLoopbackConn ensures
	// TCP_NOTSENT_LOWAT is applied across all Linux kernel versions while
	// preserving the exact SO_SNDBUF/SO_RCVBUF caps.
	tuneLoopbackConn(srv)
	assertTunedTCPSockopts(t, "accepted-post-tune", srv)

	// 2. Verify dialer Control applies SO_SNDBUF, SO_RCVBUF, and TCP_NOTSENT_LOWAT
	// directly before connect(2).
	assertTunedTCPSockopts(t, "dialed", cli.(*net.TCPConn))

	// 3. Negative control: untuned loopback sockets do not have TCP_NOTSENT_LOWAT set.
	untunedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("untuned listen: %v", err)
	}
	defer untunedLn.Close()

	untunedAcceptedCh := acceptAsync(untunedLn)
	untunedCli, err := net.Dial("tcp", untunedLn.Addr().String())
	if err != nil {
		t.Fatalf("untuned dial: %v", err)
	}
	defer untunedCli.Close()

	untunedRes := <-untunedAcceptedCh
	if untunedRes.err != nil {
		t.Fatalf("untuned accept: %v", untunedRes.err)
	}
	untunedSrv := untunedRes.conn
	defer untunedSrv.Close()

	for name, tc := range map[string]*net.TCPConn{
		"untuned-accepted": untunedSrv,
		"untuned-dialed":   untunedCli.(*net.TCPConn),
	} {
		_, _, notsent := readTCPSockopts(t, tc)
		if notsent == loopbackTCPNotsentLowat {
			t.Errorf("%s unexpectedly has TCP_NOTSENT_LOWAT = %d without tuning", name, notsent)
		}
	}
}

func TestLoopbackPostAcceptTuningOnWildcardListener(t *testing.T) {
	lc := net.ListenConfig{Control: loopbackTCPControl}
	ln, err := lc.Listen(context.Background(), "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0: %v", err)
	}
	defer ln.Close()

	if isLoopbackAddr(ln.Addr()) {
		t.Fatalf("expected wildcard listener addr %v not to be loopback", ln.Addr())
	}
	port := ln.Addr().(*net.TCPAddr).Port

	acceptedCh := acceptAsync(ln)
	cli, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial 127.0.0.1:%d: %v", port, err)
	}
	defer cli.Close()

	res := <-acceptedCh
	if res.err != nil {
		t.Fatalf("accept: %v", res.err)
	}
	srv := res.conn
	defer srv.Close()

	if !isLoopbackConn(srv) {
		t.Fatalf("expected accepted conn %v <-> %v to be loopback", srv.LocalAddr(), srv.RemoteAddr())
	}

	// Wildcard listener Control must not have pre-tuned the socket.
	if _, _, before := readTCPSockopts(t, srv); before == loopbackTCPNotsentLowat {
		t.Fatalf("wildcard accepted socket unexpectedly pre-tuned with TCP_NOTSENT_LOWAT = %d", before)
	}

	tuneLoopbackConn(srv)
	assertTunedTCPSockopts(t, "wildcard-accepted", srv)

	if _, _, cliNotsent := readTCPSockopts(t, cli.(*net.TCPConn)); cliNotsent == loopbackTCPNotsentLowat {
		t.Errorf("untuned client unexpectedly has TCP_NOTSENT_LOWAT = %d", cliNotsent)
	}
}

func TestSocks5UpstreamDialZeroAddrTunesLoopbackOnLinux(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0: %v", err)
	}
	done := make(chan struct{})
	defer func() {
		_ = ln.Close()
		<-done
	}()

	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var greet [3]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{socks5Version, socks5AuthNoAuth})
		var drain [1]byte
		_, _ = c.Read(drain[:])
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	up, err := ParseUpstream(fmt.Sprintf("socks5://0.0.0.0:%d", port))
	if err != nil {
		t.Fatalf("ParseUpstream: %v", err)
	}
	conn, err := up.(*socks5Upstream).dialAndAuth(context.Background())
	if err != nil {
		t.Fatalf("dialAndAuth(0.0.0.0:%d): %v", port, err)
	}
	defer conn.Close()

	assertTunedTCPSockopts(t, "upstream-0.0.0.0", conn.(*net.TCPConn))
}
