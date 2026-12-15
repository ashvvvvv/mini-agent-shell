package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mini-agent-shell/egress"
)

const dialUpstreamTimeout = 10 * time.Second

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
	return egress.ParseUpstream(v)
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
