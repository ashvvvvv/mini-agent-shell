package egress

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	socks5UDPNegativeCacheTTL   = 30 * time.Minute
	socks5IPv6NegativeCacheTTL  = 30 * time.Minute
	socks5NegativeProbeRetryTTL = 5 * time.Minute
	socks5AsyncProbeTimeout     = 10 * time.Second
)

type socks5ReplyError struct {
	cmd byte
	rep byte
}

func (e socks5ReplyError) Error() string {
	return fmt.Sprintf("upstream socks5 cmd=%d failed (reply=%d)", e.cmd, e.rep)
}

type upstreamDialer interface {
	DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error)
	OpenUDP(ctx context.Context) (udpTargetRelay, error)
}

type udpTargetRelay interface {
	SendTo(ctx context.Context, dstIP net.IP, dstDomain string, dstPort int, rawClientPacket []byte, hdrLen int) (int, error)
	RecvFrom(buf []byte) (start, end, payloadLen int, err error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// ParseUpstream builds a direct dialer (empty / "direct"), a chained SOCKS5
// upstream dialer ("socks5://..." / "socks5h://..."), or a native Shadowsocks
// AEAD upstream dialer ("ss://method:password@host:port").
func ParseUpstream(raw string) (upstreamDialer, error) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "direct") {
		return &directUpstream{dialer: net.Dialer{Timeout: 10 * time.Second}}, nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "ss" {
		return parseSSUpstream(u, raw)
	}
	if scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("unsupported upstream scheme %q (supported: direct, socks5://, socks5h://, ss://)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream %q missing host:port", raw)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	port, portErr := strconv.Atoi(portStr)
	if err != nil || host == "" || portErr != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("upstream %q requires explicit host:port", raw)
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return &socks5Upstream{
		addr:   u.Host,
		user:   user,
		pass:   pass,
		dialer: net.Dialer{Timeout: 10 * time.Second, Control: loopbackTCPControl},
	}, nil
}

// --- Direct Upstream ---

type directUpstream struct {
	dialer net.Dialer
}

func (d *directUpstream) DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error) {
	return d.dialer.DialContext(ctx, "tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)))
}

func (d *directUpstream) OpenUDP(_ context.Context) (udpTargetRelay, error) {
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(1 << 20)
	_ = c.SetWriteBuffer(1 << 20)
	return &directUDPRelay{conn: c}, nil
}

type directUDPRelay struct {
	conn *net.UDPConn
}

func (r *directUDPRelay) SendTo(ctx context.Context, dstIP net.IP, dstDomain string, dstPort int, rawClientPacket []byte, hdrLen int) (int, error) {
	payload := rawClientPacket[hdrLen:]
	var dstAddr net.UDPAddr
	if len(dstIP) > 0 {
		dstAddr = net.UDPAddr{IP: dstIP, Port: dstPort}
	} else {
		resolved, err := resolveUDPAddr(ctx, dstDomain, dstPort)
		if err != nil {
			return 0, err
		}
		dstAddr = *resolved
	}
	return r.conn.WriteToUDP(payload, &dstAddr)
}

func (r *directUDPRelay) RecvFrom(buf []byte) (int, int, int, error) {
	n, from, err := r.conn.ReadFromUDP(buf[maxUDPHeaderLen:])
	if err != nil {
		return 0, 0, 0, err
	}
	hdrLen := writeSocks5UDPHeaderInPlace(buf[:maxUDPHeaderLen], from)
	start := maxUDPHeaderLen - hdrLen
	return start, maxUDPHeaderLen + n, n, nil
}

func (r *directUDPRelay) SetReadDeadline(t time.Time) error {
	return r.conn.SetReadDeadline(t)
}

func (r *directUDPRelay) Close() error {
	return r.conn.Close()
}

// --- Chained SOCKS5 Upstream (RFC 1928 TCP CONNECT + UDP ASSOCIATE) ---

type socks5Upstream struct {
	addr   string
	user   string
	pass   string
	dialer net.Dialer

	udpUnsupportedUntil atomic.Int64
	udpProbing          atomic.Bool

	ipv6UnsupportedUntil atomic.Int64
	ipv6Probing          atomic.Bool
	ipv6Mu               sync.Mutex
	ipv6FirstPrefix      [4]byte
	ipv6HasFirstPrefix   bool
	ipv6ProbeHost        string
	ipv6ProbePort        int
}

func (u *socks5Upstream) dialAndAuth(ctx context.Context) (net.Conn, error) {
	conn, err := u.dialer.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	// On Linux, dialing 0.0.0.0/[::] connects over loopback without triggering
	// loopbackTCPControl; tuneLoopbackConn stays a no-op for WAN connections.
	if runtime.GOOS != "linux" || !isLoopbackHostPort(u.addr) {
		tuneLoopbackConn(conn)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	if u.user != "" || u.pass != "" {
		if _, err := conn.Write([]byte{socks5Version, 0x02, socks5AuthNoAuth, socks5AuthUserPass}); err != nil {
			_ = conn.Close()
			return nil, err
		}
	} else {
		if _, err := conn.Write([]byte{socks5Version, 0x01, socks5AuthNoAuth}); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	var mResp [2]byte
	if _, err := io.ReadFull(conn, mResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if mResp[0] != socks5Version {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream socks5 bad version %d", mResp[0])
	}
	switch mResp[1] {
	case socks5AuthNoAuth:
	case socks5AuthUserPass:
		if len(u.user) > 255 || len(u.pass) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream socks5 credentials exceed 255 bytes")
		}
		buf := make([]byte, 0, 3+len(u.user)+len(u.pass))
		buf = append(buf, socks5UserPassVersion, byte(len(u.user)))
		buf = append(buf, u.user...)
		buf = append(buf, byte(len(u.pass)))
		buf = append(buf, u.pass...)
		if _, err := conn.Write(buf); err != nil {
			_ = conn.Close()
			return nil, err
		}
		var aResp [2]byte
		if _, err := io.ReadFull(conn, aResp[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if aResp[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream socks5 auth failed (status=%d)", aResp[1])
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("upstream socks5 rejected auth method (0x%02x)", mResp[1])
	}
	return conn, nil
}

func globalIPv6Literal(host string) (net.IP, bool) {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return nil, false
	}
	ip16 := ip.To16()
	if ip16 == nil || !ip16.IsGlobalUnicast() || ip16.IsPrivate() {
		return nil, false
	}
	return ip16, true
}

func (u *socks5Upstream) clearIPv6Unsupported() {
	u.ipv6UnsupportedUntil.Store(0)
	u.ipv6Mu.Lock()
	u.ipv6HasFirstPrefix = false
	u.ipv6Mu.Unlock()
}

func (u *socks5Upstream) recordIPv6Unsupported(ip16 net.IP, host string, port int, rep byte) {
	ttl := socks5IPv6NegativeCacheTTL
	if ttl <= 0 {
		return
	}
	u.ipv6Mu.Lock()
	defer u.ipv6Mu.Unlock()
	if rep == socks5RepAtypNotSupported {
		u.ipv6ProbeHost = host
		u.ipv6ProbePort = port
		u.ipv6UnsupportedUntil.Store(time.Now().Add(ttl).UnixNano())
		return
	}
	if rep != socks5RepNetUnreachable || len(ip16) < 4 {
		return
	}
	var prefix [4]byte
	copy(prefix[:], ip16[:4])
	if !u.ipv6HasFirstPrefix {
		u.ipv6FirstPrefix = prefix
		u.ipv6HasFirstPrefix = true
		return
	}
	if prefix != u.ipv6FirstPrefix {
		u.ipv6ProbeHost = host
		u.ipv6ProbePort = port
		u.ipv6UnsupportedUntil.Store(time.Now().Add(ttl).UnixNano())
	}
}

func (u *socks5Upstream) triggerAsyncIPv6Probe(fallbackHost string, fallbackPort int) {
	if !u.ipv6Probing.CompareAndSwap(false, true) {
		return
	}
	u.ipv6Mu.Lock()
	host, port := u.ipv6ProbeHost, u.ipv6ProbePort
	u.ipv6Mu.Unlock()
	if host == "" || port <= 0 {
		host, port = fallbackHost, fallbackPort
	}
	go func() {
		defer u.ipv6Probing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), socks5AsyncProbeTimeout)
		defer cancel()
		conn, err := u.dialAndAuth(ctx)
		if err != nil {
			u.renewIPv6Backoff(socks5NegativeProbeRetryTTL)
			return
		}
		defer conn.Close()
		if err := writeSocks5Request(conn, socks5CmdConnect, host, port); err != nil {
			u.renewIPv6Backoff(socks5NegativeProbeRetryTTL)
			return
		}
		rep, _, _, err := readSocks5Reply(conn)
		if err != nil {
			u.renewIPv6Backoff(socks5NegativeProbeRetryTTL)
			return
		}
		if rep == socks5RepSuccess || rep == socks5RepConnRefused {
			u.clearIPv6Unsupported()
			return
		}
		if rep == socks5RepNetUnreachable || rep == socks5RepAtypNotSupported {
			u.renewIPv6Backoff(socks5IPv6NegativeCacheTTL)
			return
		}
		u.renewIPv6Backoff(socks5NegativeProbeRetryTTL)
	}()
}

func (u *socks5Upstream) renewIPv6Backoff(ttl time.Duration) {
	if ttl <= 0 {
		u.clearIPv6Unsupported()
		return
	}
	if u.ipv6UnsupportedUntil.Load() > 0 {
		u.ipv6UnsupportedUntil.Store(time.Now().Add(ttl).UnixNano())
	}
}

func (u *socks5Upstream) triggerAsyncUDPProbe() {
	if !u.udpProbing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer u.udpProbing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), socks5AsyncProbeTimeout)
		defer cancel()
		ctrlConn, err := u.dialAndAuth(ctx)
		if err != nil {
			u.renewUDPBackoff(socks5NegativeProbeRetryTTL)
			return
		}
		defer ctrlConn.Close()
		if err := writeSocks5Request(ctrlConn, socks5CmdUDPAssociate, "0.0.0.0", 0); err != nil {
			u.renewUDPBackoff(socks5NegativeProbeRetryTTL)
			return
		}
		rep, _, bindPort, err := readSocks5Reply(ctrlConn)
		if err != nil {
			u.renewUDPBackoff(socks5NegativeProbeRetryTTL)
			return
		}
		if rep == socks5RepSuccess && bindPort > 0 {
			u.udpUnsupportedUntil.Store(0)
			return
		}
		if rep == socks5RepRulesetNotAllowed || rep == socks5RepCmdNotSupported {
			u.renewUDPBackoff(socks5UDPNegativeCacheTTL)
			return
		}
		u.renewUDPBackoff(socks5NegativeProbeRetryTTL)
	}()
}

func (u *socks5Upstream) renewUDPBackoff(ttl time.Duration) {
	if ttl <= 0 {
		u.udpUnsupportedUntil.Store(0)
		return
	}
	if u.udpUnsupportedUntil.Load() > 0 {
		u.udpUnsupportedUntil.Store(time.Now().Add(ttl).UnixNano())
	}
}

func (u *socks5Upstream) DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error) {
	v6IP, isV6 := globalIPv6Literal(dstHost)
	if isV6 {
		if until := u.ipv6UnsupportedUntil.Load(); until > 0 {
			if time.Now().UnixNano() >= until {
				u.triggerAsyncIPv6Probe(dstHost, dstPort)
			}
			return nil, socks5ReplyError{cmd: socks5CmdConnect, rep: socks5RepNetUnreachable}
		}
	}
	conn, err := u.dialAndAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeSocks5Request(conn, socks5CmdConnect, dstHost, dstPort); err != nil {
		_ = conn.Close()
		return nil, err
	}
	rep, _, _, err := readSocks5Reply(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep != socks5RepSuccess {
		_ = conn.Close()
		if isV6 {
			if rep == socks5RepConnRefused {
				u.clearIPv6Unsupported()
			} else if rep == socks5RepNetUnreachable || rep == socks5RepAtypNotSupported {
				u.recordIPv6Unsupported(v6IP, dstHost, dstPort, rep)
			}
		}
		return nil, socks5ReplyError{cmd: socks5CmdConnect, rep: rep}
	}
	if isV6 {
		u.clearIPv6Unsupported()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (u *socks5Upstream) OpenUDP(ctx context.Context) (udpTargetRelay, error) {
	if until := u.udpUnsupportedUntil.Load(); until > 0 {
		if time.Now().UnixNano() >= until {
			u.triggerAsyncUDPProbe()
		}
		return nil, socks5ReplyError{cmd: socks5CmdUDPAssociate, rep: socks5RepCmdNotSupported}
	}
	ctrlConn, err := u.dialAndAuth(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeSocks5Request(ctrlConn, socks5CmdUDPAssociate, "0.0.0.0", 0); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	rep, bindHost, bindPort, err := readSocks5Reply(ctrlConn)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	if rep == socks5RepRulesetNotAllowed || rep == socks5RepCmdNotSupported {
		_ = ctrlConn.Close()
		if ttl := socks5UDPNegativeCacheTTL; ttl > 0 {
			u.udpUnsupportedUntil.Store(time.Now().Add(ttl).UnixNano())
		}
		return nil, socks5ReplyError{cmd: socks5CmdUDPAssociate, rep: socks5RepCmdNotSupported}
	}
	if rep != socks5RepSuccess {
		_ = ctrlConn.Close()
		return nil, socks5ReplyError{cmd: socks5CmdUDPAssociate, rep: rep}
	}
	if bindPort <= 0 {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("upstream socks5 udp associate returned invalid port %d", bindPort)
	}
	u.udpUnsupportedUntil.Store(0)
	_ = ctrlConn.SetDeadline(time.Time{})

	relayIP := net.ParseIP(bindHost)
	if relayIP == nil || relayIP.IsUnspecified() {
		if ta, ok := ctrlConn.RemoteAddr().(*net.TCPAddr); ok && ta != nil {
			relayIP = ta.IP
		}
	}
	if relayIP == nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("upstream socks5 udp associate returned invalid bind ip %q", bindHost)
	}

	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	_ = udpConn.SetReadBuffer(1 << 20)
	_ = udpConn.SetWriteBuffer(1 << 20)

	relay := &socks5UDPRelay{
		ctrlConn:  ctrlConn,
		udpConn:   udpConn,
		relayAddr: &net.UDPAddr{IP: relayIP, Port: bindPort},
	}
	go func() {
		var b [1]byte
		_, _ = ctrlConn.Read(b[:])
		_ = relay.Close()
	}()
	return relay, nil
}

type socks5UDPRelay struct {
	ctrlConn  net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
	closeOnce sync.Once
}

func (r *socks5UDPRelay) SendTo(_ context.Context, _ net.IP, _ string, _ int, rawClientPacket []byte, hdrLen int) (int, error) {
	// Forward the client's RFC 1928 UDP datagram verbatim to the upstream SOCKS5 relay.
	if _, err := r.udpConn.WriteToUDP(rawClientPacket, r.relayAddr); err != nil {
		return 0, err
	}
	return len(rawClientPacket) - hdrLen, nil
}

func (r *socks5UDPRelay) RecvFrom(buf []byte) (int, int, int, error) {
	n, _, err := r.udpConn.ReadFromUDP(buf[:udpBufSize])
	if err != nil {
		return 0, 0, 0, err
	}
	_, _, _, hdrLen, err := parseSocks5UDPDatagram(buf[:n])
	if err != nil {
		return 0, 0, 0, err
	}
	return 0, n, n - hdrLen, nil
}

func (r *socks5UDPRelay) SetReadDeadline(t time.Time) error {
	return r.udpConn.SetReadDeadline(t)
}

func (r *socks5UDPRelay) Close() error {
	var err error
	r.closeOnce.Do(func() {
		_ = r.ctrlConn.Close()
		err = r.udpConn.Close()
	})
	return err
}

func writeSocks5Request(w io.Writer, cmd byte, host string, port int) error {
	var buf [300]byte
	buf[0] = socks5Version
	buf[1] = cmd
	buf[2] = 0x00
	off := 3
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf[off] = socks5AtypIPv4
			copy(buf[off+1:off+5], ip4)
			off += 5
		} else {
			buf[off] = socks5AtypIPv6
			copy(buf[off+1:off+17], ip.To16())
			off += 17
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5 domain too long: %d", len(host))
		}
		buf[off] = socks5AtypDomain
		buf[off+1] = byte(len(host))
		copy(buf[off+2:off+2+len(host)], host)
		off += 2 + len(host)
	}
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(port))
	off += 2
	_, err := w.Write(buf[:off])
	return err
}

func readSocks5Reply(r io.Reader) (rep byte, host string, port int, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != socks5Version {
		return 0, "", 0, fmt.Errorf("invalid socks5 reply version %d", hdr[0])
	}
	rep = hdr[1]
	host, port, err = readSocks5Addr(r, hdr[3])
	return rep, host, port, err
}
