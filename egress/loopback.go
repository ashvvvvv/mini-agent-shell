package egress

import (
	"net"
	"net/netip"
	"strings"
	"syscall"
)

const (
	// Loopback TCP buffer caps applied ONLY to 127.0.0.0/8 and ::1 hops.
	// Linux doubles SO_SNDBUF/SO_RCVBUF (128 KiB -> 256 KiB kernel cap per
	// direction, 512 KiB bidirectional per socket, clamped by host
	// wmem_max/rmem_max) and sets SOCK_SNDBUF_LOCK / SOCK_RCVBUF_LOCK to
	// disable tcp_moderate_rcvbuf autotuning, preventing loopback MTU 65535 +
	// BBR/splice(2) from inflating Send-Q/Recv-Q to 4-16 MiB under backpressure.
	// With default tcp_adv_win_scale=1, rcv_wnd is 128 KiB (~2x 65,483 B
	// loopback MSS), avoiding SWS stalls while sustaining >2 Gbps/flow under
	// 0.5 ms VM jitter. Across 500 simultaneously backpressured flows on a 2 GiB
	// host, mini-agent-shell's loopback sockets stay bounded to ~125-250 MiB
	// (1-hop, uni- to bidirectional) or ~250-500 MiB (2-hop chained loopback).
	//
	// Scope: this is one-sided and caps mini-agent-shell's own Send-Q/Recv-Q
	// (and, via the bounded rcv_wnd, indirectly limits the peer's uplink
	// Send-Q). A peer's downlink Recv-Q remains governed by that peer's own
	// socket options or host tcp_rmem unless capped on the peer or via host/cgroup.
	loopbackTCPBufBytes     = 128 * 1024
	loopbackTCPNotsentLowat = 64 * 1024
)

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSpace(h[1 : len(h)-1])
	}
	if h == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(h, "."), "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.WithZone("").Unmap().IsLoopback()
}

func isLoopbackHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return isLoopbackHost(host)
}

func isLoopbackAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil && ta.IP != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			return ip.Unmap().IsLoopback()
		}
	}
	return isLoopbackHostPort(addr.String())
}

func isLoopbackConn(conn net.Conn) bool {
	return conn != nil && isLoopbackAddr(conn.LocalAddr()) && isLoopbackAddr(conn.RemoteAddr())
}

// loopbackTCPControl bounds TCP send/receive buffers before listen(2)/connect(2)
// ONLY when the resolved address is loopback. Remote WAN/LAN sockets are left
// untouched so Linux TCP buffer autotuning remains intact for high-RTT links.
// Note: Server.acceptLoop still calls tuneLoopbackConn post-accept because
// Linux kernels before ~6.15 do not inherit TCP_NOTSENT_LOWAT across accept(2).
func loopbackTCPControl(network, address string, c syscall.RawConn) error {
	if !strings.HasPrefix(network, "tcp") || !isLoopbackHostPort(address) {
		return nil
	}
	// Best-effort: never fail Listen/Dial on restrictive seccomp or older kernels.
	_ = tuneLoopbackRawConn(c)
	return nil
}
