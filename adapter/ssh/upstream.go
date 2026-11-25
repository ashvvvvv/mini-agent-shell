package ssh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	dialUpstreamTimeout = 10 * time.Second

	socks5Version      = 0x05
	socks5AuthNoAuth   = 0x00
	socks5AuthUserPass = 0x02
	socks5UserPassVer  = 0x01
	socks5CmdConnect   = 0x01
	socks5AtypIPv4     = 0x01
	socks5AtypDomain   = 0x03
	socks5AtypIPv6     = 0x04
	socks5RepSuccess   = 0x00
)

var errProhibitedTarget = errors.New("prohibited private or loopback target address")

var blockedTargetPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

type sshUpstreamDialer interface {
	DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error)
}

func parseSSHUpstream(raw string) (sshUpstreamDialer, error) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "direct") {
		return &directSSHUpstream{
			dialer: net.Dialer{
				Timeout: dialUpstreamTimeout,
				Control: blockPrivateDialControl,
			},
		}, nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("unsupported upstream scheme %q (supported: direct, socks5://, socks5h://)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream %q missing host:port", raw)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || portStr == "" {
		return nil, fmt.Errorf("upstream %q requires explicit host:port", raw)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return nil, fmt.Errorf("upstream %q has invalid port %q", raw, portStr)
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return &socks5SSHUpstream{
		addr:   net.JoinHostPort(host, strconv.Itoa(p)),
		user:   user,
		pass:   pass,
		dialer: net.Dialer{Timeout: dialUpstreamTimeout},
	}, nil
}

// validateClientTarget validates the client's RFC 4254 direct-tcpip destination
// and blocks loopback/RFC1918/link-local targets regardless of upstream type so
// tunnel users cannot probe host loopback or private LAN services.
func validateClientTarget(destHost string, destPort uint32) (string, int, error) {
	if destPort == 0 || destPort > 65535 {
		return "", 0, fmt.Errorf("invalid destination port %d", destPort)
	}
	host := strings.TrimSpace(destHost)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSpace(host[1 : len(host)-1])
	}
	if host == "" {
		return "", 0, errors.New("empty destination host")
	}
	lowerHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return "", 0, errProhibitedTarget
	}

	ipCandidate := host
	if idx := strings.IndexByte(ipCandidate, '%'); idx >= 0 {
		ipCandidate = ipCandidate[:idx]
	}
	if addr, err := netip.ParseAddr(ipCandidate); err == nil {
		if isBlockedTargetAddr(addr) {
			return "", 0, errProhibitedTarget
		}
	} else if ip := net.ParseIP(ipCandidate); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok && isBlockedTargetAddr(addr) {
			return "", 0, errProhibitedTarget
		}
	}

	return host, int(destPort), nil
}

func isBlockedTargetAddr(addr netip.Addr) bool {
	u := addr.Unmap()
	if !u.IsValid() {
		return true
	}
	if u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsUnspecified() || u.IsMulticast() {
		return true
	}
	for _, pfx := range blockedTargetPrefixes {
		if pfx.Contains(u) {
			return true
		}
	}
	return false
}

func blockPrivateDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if isBlockedTargetAddr(addr) {
		return errProhibitedTarget
	}
	return nil
}

type directSSHUpstream struct {
	dialer net.Dialer
}

func (d *directSSHUpstream) DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error) {
	return d.dialer.DialContext(ctx, "tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)))
}

type socks5SSHUpstream struct {
	addr   string
	user   string
	pass   string
	dialer net.Dialer
}

func (u *socks5SSHUpstream) DialTCP(ctx context.Context, dstHost string, dstPort int) (net.Conn, error) {
	conn, err := u.dialer.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(dialUpstreamTimeout))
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

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if methodResp[0] != socks5Version {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream socks5 invalid version %d", methodResp[0])
	}
	switch methodResp[1] {
	case socks5AuthNoAuth:
	case socks5AuthUserPass:
		if len(u.user) > 255 || len(u.pass) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream socks5 credentials exceed 255 bytes")
		}
		authBuf := make([]byte, 0, 3+len(u.user)+len(u.pass))
		authBuf = append(authBuf, socks5UserPassVer, byte(len(u.user)))
		authBuf = append(authBuf, u.user...)
		authBuf = append(authBuf, byte(len(u.pass)))
		authBuf = append(authBuf, u.pass...)
		if _, err := conn.Write(authBuf); err != nil {
			_ = conn.Close()
			return nil, err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream socks5 authentication failed (status=%d)", authResp[1])
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("upstream socks5 rejected auth methods (0x%02x)", methodResp[1])
	}

	if err := writeSocks5Connect(conn, dstHost, dstPort); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := readSocks5ConnectReply(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func writeSocks5Connect(w io.Writer, host string, port int) error {
	var buf [300]byte
	buf[0] = socks5Version
	buf[1] = socks5CmdConnect
	buf[2] = 0x00
	off := 3

	ipCandidate := host
	if idx := strings.IndexByte(ipCandidate, '%'); idx >= 0 {
		ipCandidate = ipCandidate[:idx]
	}
	if addr, err := netip.ParseAddr(ipCandidate); err == nil {
		u := addr.Unmap()
		if u.Is4() {
			ip4 := u.As4()
			buf[off] = socks5AtypIPv4
			copy(buf[off+1:off+5], ip4[:])
			off += 5
		} else {
			ip16 := u.As16()
			buf[off] = socks5AtypIPv6
			copy(buf[off+1:off+17], ip16[:])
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

func readSocks5ConnectReply(r io.Reader) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socks5Version {
		return fmt.Errorf("upstream socks5 invalid reply version %d", hdr[0])
	}
	if hdr[1] != socks5RepSuccess {
		return fmt.Errorf("upstream socks5 connect failed (reply=%d)", hdr[1])
	}
	switch hdr[3] {
	case socks5AtypIPv4:
		var discard [6]byte
		_, err := io.ReadFull(r, discard[:])
		return err
	case socks5AtypIPv6:
		var discard [18]byte
		_, err := io.ReadFull(r, discard[:])
		return err
	case socks5AtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return err
		}
		discard := make([]byte, int(dlen[0])+2)
		_, err := io.ReadFull(r, discard)
		return err
	default:
		return fmt.Errorf("upstream socks5 unsupported reply atyp %d", hdr[3])
	}
}
