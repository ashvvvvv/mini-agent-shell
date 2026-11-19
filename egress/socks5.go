package egress

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/counter"
)

const (
	socks5Version          = 0x05
	socks5AuthNoAuth       = 0x00
	socks5AuthUserPass     = 0x02
	socks5AuthNoAcceptable = 0xFF
	socks5UserPassVersion  = 0x01

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess          = 0x00
	socks5RepServerFailure    = 0x01
	socks5RepNetUnreachable   = 0x03
	socks5RepHostUnreachable  = 0x04
	socks5RepConnRefused      = 0x05
	socks5RepCmdNotSupported  = 0x07
	socks5RepAtypNotSupported = 0x08

	tcpBufSize      = 16 * 1024
	udpBufSize      = 65536
	maxUDPHeaderLen = 262
	udpIdleTimeout  = 2 * time.Minute
)

var (
	tcpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, tcpBufSize)
			return &b
		},
	}
	udpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, maxUDPHeaderLen+udpBufSize)
			return &b
		},
	}
)

// Options configures the local pure-stdlib SOCKS5 egress rate-limiting proxy.
type Options struct {
	ListenAddr     string // e.g. "127.0.0.1:0" or "127.0.0.1:10809"
	Username       string // Optional static credential; auto-generated if empty when RequireAuth is true
	Password       string
	RequireAuth    bool   // Require RFC 1929 username/password auth
	InboundTag     string // Tag used when AccountTraffic is true
	AccountTraffic bool   // Also count bytes in TrafficHook (false when core's own stats API counts per-user bytes)
}

// Server is a minimal, zero-dependency local SOCKS5 (TCP + UDP) egress proxy
// that enforces directional token-bucket rate limits for external core binaries.
type Server struct {
	opts     Options
	hook     *core.TrafficHook
	ln       net.Listener
	host     string
	port     int
	username string
	password string
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func StartServer(opts Options, hook *core.TrafficHook) (*Server, error) {
	listen := strings.TrimSpace(opts.ListenAddr)
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	user := opts.Username
	pass := opts.Password
	if opts.RequireAuth && (user == "" || pass == "") {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("generate egress credentials: %w", err)
		}
		if user == "" {
			user = "sh_" + hex.EncodeToString(b[:8])
		}
		if pass == "" {
			pass = hex.EncodeToString(b[8:24])
		}
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, fmt.Errorf("listen local socks5 egress %q: %w", listen, err)
	}
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("unexpected listener addr %T", ln.Addr())
	}
	host := ta.IP.String()
	if ta.IP == nil || ta.IP.IsUnspecified() {
		host = "127.0.0.1"
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		opts:     opts,
		hook:     hook,
		ln:       ln,
		host:     host,
		port:     ta.Port,
		username: user,
		password: pass,
		ctx:      ctx,
		cancel:   cancel,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *Server) Endpoint() *core.EgressEndpoint {
	return &core.EgressEndpoint{
		Host:     s.host,
		Port:     s.port,
		Username: s.username,
		Password: s.password,
	}
}

func (s *Server) Addr() string {
	return net.JoinHostPort(s.host, strconv.Itoa(s.port))
}

func (s *Server) Close() error {
	s.cancel()
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	authUser, err := s.negotiateAuth(conn)
	if err != nil {
		return
	}

	cmd, dstHost, dstPort, err := readSocks5Request(conn)
	if err != nil {
		var atypErr errUnsupportedAtyp
		if errors.As(err, &atypErr) {
			_ = writeSocks5Reply(conn, socks5RepAtypNotSupported, net.IPv4zero, 0)
		}
		return
	}
	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case socks5CmdConnect:
		s.handleConnect(conn, authUser, dstHost, dstPort)
	case socks5CmdUDPAssociate:
		s.handleUDPAssociate(conn, authUser)
	default:
		_ = writeSocks5Reply(conn, socks5RepCmdNotSupported, net.IPv4zero, 0)
	}
}

func (s *Server) negotiateAuth(conn net.Conn) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != socks5Version || hdr[1] == 0 {
		return "", fmt.Errorf("invalid socks5 greeting")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}

	hasNoAuth := false
	hasUserPass := false
	for _, m := range methods {
		if m == socks5AuthNoAuth {
			hasNoAuth = true
		} else if m == socks5AuthUserPass {
			hasUserPass = true
		}
	}

	if s.username != "" {
		if !hasUserPass {
			_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
			return "", fmt.Errorf("client did not offer user/pass auth")
		}
		if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
			return "", err
		}
		return s.authenticateUserPass(conn)
	}

	if hasNoAuth {
		if _, err := conn.Write([]byte{socks5Version, socks5AuthNoAuth}); err != nil {
			return "", err
		}
		return "", nil
	}
	_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
	return "", fmt.Errorf("no acceptable auth method")
}

func (s *Server) authenticateUserPass(conn net.Conn) (string, error) {
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return "", err
	}
	if verLen[0] != socks5UserPassVersion {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return "", fmt.Errorf("invalid user/pass version")
	}
	userBytes := make([]byte, verLen[1])
	if _, err := io.ReadFull(conn, userBytes); err != nil {
		return "", err
	}
	var passLen [1]byte
	if _, err := io.ReadFull(conn, passLen[:]); err != nil {
		return "", err
	}
	passBytes := make([]byte, passLen[0])
	if _, err := io.ReadFull(conn, passBytes); err != nil {
		return "", err
	}

	userMatch := subtle.ConstantTimeCompare(userBytes, []byte(s.username)) == 1
	passMatch := subtle.ConstantTimeCompare(passBytes, []byte(s.password)) == 1
	if !userMatch || !passMatch {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return "", fmt.Errorf("invalid socks5 credentials")
	}
	if _, err := conn.Write([]byte{socks5UserPassVersion, 0x00}); err != nil {
		return "", err
	}
	return string(userBytes), nil
}

type errUnsupportedAtyp struct{ atyp byte }

func (e errUnsupportedAtyp) Error() string { return fmt.Sprintf("unsupported atyp %d", e.atyp) }

func readSocks5Request(r io.Reader) (cmd byte, host string, port int, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != socks5Version {
		return 0, "", 0, fmt.Errorf("invalid socks5 version %d", hdr[0])
	}
	cmd = hdr[1]
	host, port, err = readSocks5Addr(r, hdr[3])
	return cmd, host, port, err
}

func readSocks5Addr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	default:
		return "", 0, errUnsupportedAtyp{atyp: atyp}
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(r, portBytes[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(portBytes[:])), nil
}

func writeSocks5Reply(w io.Writer, rep byte, bindIP net.IP, bindPort int) error {
	var buf [22]byte
	buf[0] = socks5Version
	buf[1] = rep
	buf[2] = 0x00
	var n int
	if ip4 := bindIP.To4(); ip4 != nil {
		buf[3] = socks5AtypIPv4
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], uint16(bindPort))
		n = 10
	} else if ip16 := bindIP.To16(); ip16 != nil {
		buf[3] = socks5AtypIPv6
		copy(buf[4:20], ip16)
		binary.BigEndian.PutUint16(buf[20:22], uint16(bindPort))
		n = 22
	} else {
		buf[3] = socks5AtypIPv4
		copy(buf[4:8], net.IPv4zero)
		binary.BigEndian.PutUint16(buf[8:10], uint16(bindPort))
		n = 10
	}
	_, err := w.Write(buf[:n])
	return err
}

func (s *Server) handleConnect(clientConn net.Conn, userKey, dstHost string, dstPort int) {
	dialCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	target, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(dialCtx, "tcp", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)))
	cancel()
	if err != nil {
		rep := byte(socks5RepHostUnreachable)
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "refused") {
			rep = socks5RepConnRefused
		} else if strings.Contains(msg, "network is unreachable") {
			rep = socks5RepNetUnreachable
		}
		_ = writeSocks5Reply(clientConn, rep, net.IPv4zero, 0)
		return
	}
	defer target.Close()

	var bindIP net.IP = net.IPv4zero
	bindPort := 0
	if ta, ok := target.LocalAddr().(*net.TCPAddr); ok && ta != nil {
		bindIP = ta.IP
		bindPort = ta.Port
	}
	if err := writeSocks5Reply(clientConn, socks5RepSuccess, bindIP, bindPort); err != nil {
		return
	}

	wrapped := clientConn
	if s.hook != nil {
		if s.opts.AccountTraffic && userKey != "" {
			wrapped = s.hook.WrapConn(clientConn, s.opts.InboundTag, userKey)
		} else {
			wrapped = s.hook.WrapRateLimitOnly(clientConn, userKey)
		}
	}
	bidiCopy(wrapped, target)
}

func (s *Server) handleUDPAssociate(ctrlConn net.Conn, userKey string) {
	bindIP := net.IPv4(127, 0, 0, 1)
	if ta, ok := ctrlConn.LocalAddr().(*net.TCPAddr); ok && ta != nil && ta.IP != nil && !ta.IP.IsUnspecified() {
		bindIP = ta.IP
	}
	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeSocks5Reply(ctrlConn, socks5RepServerFailure, net.IPv4zero, 0)
		return
	}
	defer clientUDP.Close()

	remoteUDP, err := net.ListenUDP("udp", nil)
	if err != nil {
		_ = writeSocks5Reply(ctrlConn, socks5RepServerFailure, net.IPv4zero, 0)
		return
	}
	defer remoteUDP.Close()

	relayPort := clientUDP.LocalAddr().(*net.UDPAddr).Port
	if err := writeSocks5Reply(ctrlConn, socks5RepSuccess, bindIP, relayPort); err != nil {
		return
	}

	var nodeRx, nodeTx, userRx, userTx *counter.RateLimiter
	var storage *counter.TrafficStorage
	if s.hook != nil {
		nodeRx, nodeTx, userRx, userTx = s.hook.DirectionalLimiters(userKey)
		if s.opts.AccountTraffic && userKey != "" {
			storage = s.hook.Storage(s.opts.InboundTag, userKey)
		}
	}

	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = ctrlConn.Close()
			_ = clientUDP.Close()
			_ = remoteUDP.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Add(3)

	// Monitor TCP control connection closure (RFC 1928 UDP association lifetime).
	go func() {
		defer wg.Done()
		defer closeAll()
		var b [1]byte
		_, _ = ctrlConn.Read(b[:])
	}()

	var clientAddrMu sync.Mutex
	var clientAddr *net.UDPAddr

	// Client -> Remote
	go func() {
		defer wg.Done()
		defer closeAll()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := (*bufPtr)[:udpBufSize]
		for {
			_ = clientUDP.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, from, err := clientUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			clientAddrMu.Lock()
			if clientAddr == nil {
				clientAddr = from
			}
			clientAddrMu.Unlock()

			dstHost, dstPort, hdrLen, err := parseSocks5UDPDatagram(buf[:n])
			if err != nil {
				continue
			}
			payload := buf[hdrLen:n]
			if !allowUDP(len(payload), nodeRx, userRx) {
				continue
			}
			dstAddr, err := resolveUDPAddr(s.ctx, dstHost, dstPort)
			if err != nil {
				continue
			}
			if _, err := remoteUDP.WriteToUDP(payload, dstAddr); err == nil && storage != nil {
				storage.UpCounter.Add(int64(len(payload)))
			}
		}
	}()

	// Remote -> Client
	go func() {
		defer wg.Done()
		defer closeAll()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr
		payload := buf[maxUDPHeaderLen:]
		for {
			_ = remoteUDP.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, from, err := remoteUDP.ReadFromUDP(payload)
			if err != nil {
				return
			}
			clientAddrMu.Lock()
			cAddr := clientAddr
			clientAddrMu.Unlock()
			if cAddr == nil {
				continue
			}
			if !allowUDP(n, nodeTx, userTx) {
				continue
			}
			hdr := buildSocks5UDPHeader(from)
			start := maxUDPHeaderLen - len(hdr)
			copy(buf[start:maxUDPHeaderLen], hdr)
			if _, err := clientUDP.WriteToUDP(buf[start:maxUDPHeaderLen+n], cAddr); err == nil && storage != nil {
				storage.DownCounter.Add(int64(n))
			}
		}
	}()

	wg.Wait()
}

func allowUDP(n int, lims ...*counter.RateLimiter) bool {
	for _, l := range lims {
		if l == nil {
			continue
		}
		if ok, err := l.Allow(n); err != nil || !ok {
			return false
		}
	}
	return true
}

func parseSocks5UDPDatagram(pkt []byte) (host string, port int, hdrLen int, err error) {
	if len(pkt) <= 6 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return "", 0, 0, fmt.Errorf("invalid socks5 udp datagram")
	}
	atyp := pkt[3]
	off := 4
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+4+2 {
			return "", 0, 0, fmt.Errorf("short ipv4 udp header")
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case socks5AtypIPv6:
		if len(pkt) < off+16+2 {
			return "", 0, 0, fmt.Errorf("short ipv6 udp header")
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return "", 0, 0, fmt.Errorf("short domain udp header")
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return "", 0, 0, fmt.Errorf("short domain udp header")
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	default:
		return "", 0, 0, errUnsupportedAtyp{atyp: atyp}
	}
	port = int(binary.BigEndian.Uint16(pkt[off : off+2]))
	off += 2
	return host, port, off, nil
}

func buildSocks5UDPHeader(addr *net.UDPAddr) []byte {
	if ip4 := addr.IP.To4(); ip4 != nil {
		out := make([]byte, 10)
		out[3] = socks5AtypIPv4
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], uint16(addr.Port))
		return out
	}
	ip16 := addr.IP.To16()
	out := make([]byte, 22)
	out[3] = socks5AtypIPv6
	copy(out[4:20], ip16)
	binary.BigEndian.PutUint16(out[20:22], uint16(addr.Port))
	return out
}

func resolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(rctx, "ip", host)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("no IP for %q", host)
	}
	return &net.UDPAddr{IP: ips[0], Port: port}, nil
}

func bidiCopy(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		bufPtr := tcpBufPool.Get().(*[]byte)
		defer tcpBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(dst, src, *bufPtr)
		closeWrite(dst)
	}
	go copyDir(b, a)
	go copyDir(a, b)
	wg.Wait()
}

func closeWrite(c net.Conn) {
	type halfCloser interface{ CloseWrite() error }
	type unwrapper interface{ Upstream() any }
	for cur := any(c); cur != nil; {
		if hc, ok := cur.(halfCloser); ok {
			_ = hc.CloseWrite()
			return
		}
		if uw, ok := cur.(unwrapper); ok {
			cur = uw.Upstream()
			continue
		}
		return
	}
}
