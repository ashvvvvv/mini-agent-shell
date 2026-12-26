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
	"maps"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	socks5RepRulesetNotAllowed = 0x02
	socks5RepNetUnreachable   = 0x03
	socks5RepHostUnreachable  = 0x04
	socks5RepConnRefused      = 0x05
	socks5RepCmdNotSupported  = 0x07
	socks5RepAtypNotSupported = 0x08

	tcpBufSize               = 32 * 1024
	spliceChunkBytes         = 256 * 1024
	udpBufSize               = 65536
	maxUDPHeaderLen          = 262
	udpIdleTimeout           = 2 * time.Minute
	udpDeadlineRefreshPeriod = 5 * time.Second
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

// Options configures the local pure-stdlib SOCKS5 egress control & rate-limiting proxy.
type Options struct {
	ListenAddr          string // e.g. "127.0.0.1:0" or "127.0.0.1:10809"
	UpstreamURL         string // "" / "direct" or "socks5://[user:pass@]host:port" for chained multi-hop egress
	Username            string // Optional static shared username; auto-generated if empty when RequireAuth is true
	Password            string // Shared secret between external core and shell; auto-generated if empty when RequireAuth is true
	RequireAuth         bool   // Require RFC 1929 username/password auth
	AllowDynamicUsers   bool   // Accept active panel UUID/ID/Name as SOCKS5 username (with shared Password) for per-UUID auth, stats, rate-limiting & instant kick
	AccountDynamicUsers bool   // Count per-UUID bytes in TrafficHook for dynamic per-user sessions
	InboundTag          string // Tag used for TrafficHook accounting
	AccountTraffic      bool   // Count bytes even for static shared sessions (false when core's own metrics API counts per-UUID bytes)
}

// Server is a minimal, zero-dependency local SOCKS5 (TCP + UDP) egress hub
// supporting:
//   - Linux splice(2) zero-copy TCP fast path when no rate limiter is active
//   - Zero-allocation UDP relay hot path with throttled deadline refreshes
//   - Dynamic per-UUID auth, accounting, bidirectional rate limiting & instant kick
//   - Direct or chained SOCKS5 upstream forwarding (TCP + UDP)
type Server struct {
	opts            Options
	hook            *core.TrafficHook
	upstreamMu      sync.RWMutex
	defaultUpstream upstreamDialer
	upstreams       map[string]upstreamDialer
	defaults        map[string]string
	routeUsers      map[string]string
	ln              net.Listener
	host            string
	port            int
	username        string
	password        string
	inboundTag      atomic.Value // stores string; allows updating discovered tag after engine.Start()
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
}

func StartServer(opts Options, hook *core.TrafficHook) (*Server, error) {
	up, err := ParseUpstream(opts.UpstreamURL)
	if err != nil {
		return nil, err
	}
	listen := strings.TrimSpace(opts.ListenAddr)
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	user := opts.Username
	pass := opts.Password
	if (opts.RequireAuth || opts.AllowDynamicUsers) && (user == "" || pass == "") {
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

	lc := net.ListenConfig{Control: loopbackTCPControl}
	ln, err := lc.Listen(context.Background(), "tcp", listen)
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
		opts:            opts,
		hook:            hook,
		defaultUpstream: up,
		ln:              ln,
		host:            host,
		port:            ta.Port,
		username:        user,
		password:        pass,
		ctx:             ctx,
		cancel:          cancel,
	}
	s.inboundTag.Store(opts.InboundTag)
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// SetInboundUpstreams swaps all routes only after every URL parses.
func (s *Server) SetInboundUpstreams(routes map[string]string) error {
	return s.SetUpstreams(routes, nil)
}

func (s *Server) SetUpstreams(routes, defaults map[string]string) error {
	next := make(map[string]upstreamDialer, len(routes))
	for tag, raw := range routes {
		up, err := ParseUpstream(raw)
		if err != nil || tag == "" {
			return fmt.Errorf("invalid inbound upstream for %q", tag)
		}
		next[tag] = up
	}
	for tag, ref := range defaults {
		if next[ref] == nil {
			return fmt.Errorf("unknown upstream for %q", tag)
		}
	}
	s.upstreamMu.Lock()
	s.upstreams, s.defaults = next, maps.Clone(defaults)
	s.upstreamMu.Unlock()
	return nil
}

// SetRouteUsers binds static SOCKS5 usernames (sharing the server password) to
// named upstream refs for static-egress cores that dispatch routes via ACL.
func (s *Server) SetRouteUsers(routes map[string]string) error {
	if len(routes) > 0 && s.password == "" {
		return fmt.Errorf("route users require authenticated egress server")
	}
	s.upstreamMu.Lock()
	defer s.upstreamMu.Unlock()
	for user, ref := range routes {
		if user == "" || user == s.username || s.upstreams[ref] == nil {
			return fmt.Errorf("invalid egress route user %q -> %q", user, ref)
		}
	}
	s.routeUsers = maps.Clone(routes)
	return nil
}
func (s *Server) upstreamFor(tag string) upstreamDialer {
	if tag == "" {
		tag = s.defaultInboundTag()
	}
	s.upstreamMu.RLock()
	defer s.upstreamMu.RUnlock()
	if ref := s.defaults[tag]; ref != "" {
		tag = ref
	}
	if u := s.upstreams[tag]; u != nil {
		return u
	}
	return s.defaultUpstream
}

// SetInboundTag updates the fallback for usernames without an inbound prefix.
func (s *Server) SetInboundTag(tag string) {
	if s == nil {
		return
	}
	s.inboundTag.Store(strings.TrimSpace(tag))
}

func (s *Server) defaultInboundTag() string {
	if v, ok := s.inboundTag.Load().(string); ok {
		return v
	}
	return s.opts.InboundTag
}

func (s *Server) Endpoint() *core.EgressEndpoint {
	return &core.EgressEndpoint{
		Host:            s.host,
		Port:            s.port,
		Username:        s.username,
		Password:        s.password,
		UserPassthrough: s.opts.AllowDynamicUsers && s.opts.AccountDynamicUsers,
	}
}

func (s *Server) Addr() string {
	return net.JoinHostPort(s.host, strconv.Itoa(s.port))
}

// Drain stops admission and joins active transfers before the final snapshot.
func (s *Server) Drain() {
	s.cancel()
	if ln, ok := s.ln.(*net.TCPListener); ok {
		_ = ln.SetDeadline(time.Now())
	} else {
		_ = s.ln.Close()
	}
	s.wg.Wait()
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
		// Always tune accepted loopback connections post-accept: ListenConfig.Control
		// locks SO_SNDBUF/SO_RCVBUF and rcv_wscale pre-SYN-ACK, while Linux kernels
		// before ~6.15 (including 6.8/6.11/6.12) do not inherit TCP_NOTSENT_LOWAT
		// across accept(2). This is a no-op for non-loopback WAN/LAN connections.
		tuneLoopbackConn(conn)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			stop := context.AfterFunc(s.ctx, func() { _ = conn.Close() })
			defer stop()
			s.handleConn(conn)
		}()
	}
}

type authIdentity struct {
	rawUser    string
	storageTag string
	upstream   upstreamDialer
	isDynamic  bool
}

// splitDynamicIdentity splits an optional "<inboundTag>|<rawUser>" username
// (used by multi-inbound adapters such as xray topology mode) into its inbound
// tag override and raw user key. Single-inbound usernames without "|" return
// ("", s).
func splitDynamicIdentity(s string) (inboundOverride, rawUser string) {
	if tag, user, ok := strings.Cut(s, "|"); ok && tag != "" && user != "" {
		return tag, user
	}
	return "", s
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	ident, err := s.negotiateAuth(conn)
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

	if ident.upstream == nil {
		ident.upstream = s.upstreamFor("")
	}
	switch cmd {
	case socks5CmdConnect:
		s.handleConnect(conn, ident, dstHost, dstPort)
	case socks5CmdUDPAssociate:
		s.handleUDPAssociate(conn, ident)
	default:
		_ = writeSocks5Reply(conn, socks5RepCmdNotSupported, net.IPv4zero, 0)
	}
}

func (s *Server) negotiateAuth(conn net.Conn) (authIdentity, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return authIdentity{}, err
	}
	if hdr[0] != socks5Version || hdr[1] == 0 {
		return authIdentity{}, fmt.Errorf("invalid socks5 greeting")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return authIdentity{}, err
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

	if s.password != "" {
		if !hasUserPass {
			_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
			return authIdentity{}, fmt.Errorf("client did not offer user/pass auth")
		}
		if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
			return authIdentity{}, err
		}
		return s.authenticateUserPass(conn)
	}

	if hasNoAuth {
		if _, err := conn.Write([]byte{socks5Version, socks5AuthNoAuth}); err != nil {
			return authIdentity{}, err
		}
		return authIdentity{}, nil
	}
	_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
	return authIdentity{}, fmt.Errorf("no acceptable auth method")
}

func (s *Server) authenticateUserPass(conn net.Conn) (authIdentity, error) {
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return authIdentity{}, err
	}
	if verLen[0] != socks5UserPassVersion {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return authIdentity{}, fmt.Errorf("invalid user/pass version")
	}
	userBytes := make([]byte, verLen[1])
	if _, err := io.ReadFull(conn, userBytes); err != nil {
		return authIdentity{}, err
	}
	var passLen [1]byte
	if _, err := io.ReadFull(conn, passLen[:]); err != nil {
		return authIdentity{}, err
	}
	passBytes := make([]byte, passLen[0])
	if _, err := io.ReadFull(conn, passBytes); err != nil {
		return authIdentity{}, err
	}

	if subtle.ConstantTimeCompare(passBytes, []byte(s.password)) != 1 {
		_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
		return authIdentity{}, fmt.Errorf("invalid socks5 password")
	}

	userStr := string(userBytes)
	if s.username != "" && subtle.ConstantTimeCompare(userBytes, []byte(s.username)) == 1 {
		if _, err := conn.Write([]byte{socks5UserPassVersion, 0x00}); err != nil {
			return authIdentity{}, err
		}
		return authIdentity{rawUser: userStr, isDynamic: false}, nil
	}

	s.upstreamMu.RLock()
	routeRef, isRouteUser := s.routeUsers[userStr]
	var routeUp upstreamDialer
	if isRouteUser {
		routeUp = s.upstreams[routeRef]
	}
	s.upstreamMu.RUnlock()
	if isRouteUser {
		if routeUp == nil {
			_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
			return authIdentity{}, fmt.Errorf("unavailable egress route")
		}
		if _, err := conn.Write([]byte{socks5UserPassVersion, 0x00}); err != nil {
			return authIdentity{}, err
		}
		return authIdentity{rawUser: userStr, upstream: routeUp, isDynamic: false}, nil
	}

	if s.opts.AllowDynamicUsers && s.hook != nil && s.hook.Users() != nil {
		inOverride, rawUser := splitDynamicIdentity(userStr)
		tag := inOverride
		if tag == "" {
			tag = s.defaultInboundTag()
		}
		id, ref, ob, relay, ok := s.hook.Users().ResolveRoute(tag, rawUser)
		if ok {
			var up upstreamDialer
			if ref == "" {
				up = s.upstreamFor(tag)
			} else {
				s.upstreamMu.RLock()
				up = s.upstreams[ref]
				s.upstreamMu.RUnlock()
				if up == nil {
					_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
					return authIdentity{}, fmt.Errorf("unavailable egress route")
				}
			}
			if _, err := conn.Write([]byte{socks5UserPassVersion, 0x00}); err != nil {
				return authIdentity{}, err
			}
			user := strconv.Itoa(id)
			if relay {
				user = "__relay__"
			}
			return authIdentity{rawUser: user, storageTag: core.TrafficTag(tag, ob), upstream: up, isDynamic: true}, nil
		}
	}

	_, _ = conn.Write([]byte{socks5UserPassVersion, 0x01})
	return authIdentity{}, fmt.Errorf("unauthorized socks5 user %q", userStr)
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

func (s *Server) sessionControls(ident authIdentity) (storage *counter.TrafficStorage, nodeRx, nodeTx, userRx, userTx *counter.RateLimiter) {
	if s.hook == nil {
		return nil, nil, nil, nil, nil
	}
	userLookup := ""
	if ident.isDynamic {
		userLookup = ident.rawUser
	}
	nodeRx, nodeTx, userRx, userTx = s.hook.DirectionalLimiters(userLookup)

	shouldCount := (ident.isDynamic && s.opts.AccountDynamicUsers) || (!ident.isDynamic && s.opts.AccountTraffic && ident.rawUser != "")
	if shouldCount {
		tag := ident.storageTag
		if tag == "" {
			tag = s.defaultInboundTag()
		}
		storage = s.hook.Storage(tag, ident.rawUser)
	}
	return storage, nodeRx, nodeTx, userRx, userTx
}

func socks5ReplyForErr(err error, fallback byte) byte {
	var s5Err socks5ReplyError
	if errors.As(err, &s5Err) && s5Err.rep >= socks5RepServerFailure && s5Err.rep <= socks5RepAtypNotSupported {
		return s5Err.rep
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "refused") {
		return socks5RepConnRefused
	}
	if strings.Contains(msg, "network is unreachable") {
		return socks5RepNetUnreachable
	}
	return fallback
}

func (s *Server) handleConnect(clientConn net.Conn, ident authIdentity, dstHost string, dstPort int) {
	dialCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	target, err := ident.upstream.DialTCP(dialCtx, dstHost, dstPort)
	cancel()
	if err != nil {
		_ = writeSocks5Reply(clientConn, socks5ReplyForErr(err, socks5RepHostUnreachable), net.IPv4zero, 0)
		return
	}
	defer target.Close()
	stop := context.AfterFunc(s.ctx, func() { _ = target.Close() })
	defer stop()

	var bindIP net.IP = net.IPv4zero
	bindPort := 0
	if ta, ok := target.LocalAddr().(*net.TCPAddr); ok && ta != nil {
		bindIP = ta.IP
		bindPort = ta.Port
	}
	if err := writeSocks5Reply(clientConn, socks5RepSuccess, bindIP, bindPort); err != nil {
		return
	}

	storage, nodeRx, nodeTx, userRx, userTx := s.sessionControls(ident)
	if userRx != nil {
		defer userRx.Track(clientConn)()
		defer userRx.Track(target)()
	}

	var upCounter, downCounter *atomic.Int64
	if storage != nil {
		upCounter = &storage.UpCounter
		downCounter = &storage.DownCounter
	}

	var wg sync.WaitGroup
	wg.Add(2)
	// Client -> Target (uplink)
	go func() {
		defer wg.Done()
		copyTCPDirection(target, clientConn, upCounter, nodeRx, userRx)
		closeWrite(target)
	}()
	// Target -> Client (downlink)
	go func() {
		defer wg.Done()
		copyTCPDirection(clientConn, target, downCounter, nodeTx, userTx)
		closeWrite(clientConn)
	}()
	wg.Wait()
}

// copyTCPDirection copies from src to dst using Linux splice(2) zero-copy
// whenever no rate limiter is active on this direction, and seamlessly switches
// to pooled 32KB buffered rate-limited copy if a rate limit becomes active
// mid-connection (without dropping the live TCP session).
func copyTCPDirection(dst, src net.Conn, byteCounter *atomic.Int64, nodeLim, userLim *counter.RateLimiter) {
	dstTCP, dstOK := dst.(*net.TCPConn)
	srcTCP, srcOK := src.(*net.TCPConn)
	canSplice := runtime.GOOS == "linux" && dstOK && srcOK

	var bufPtr *[]byte
	defer func() {
		if bufPtr != nil {
			tcpBufPool.Put(bufPtr)
		}
	}()

	for {
		if userLim != nil && userLim.Closed() {
			return
		}
		if canSplice && !nodeLim.Active() && !userLim.Active() {
			lr := io.LimitedReader{R: srcTCP, N: spliceChunkBytes}
			n, err := dstTCP.ReadFrom(&lr)
			if n > 0 && byteCounter != nil {
				byteCounter.Add(n)
			}
			if err != nil || lr.N > 0 {
				return
			}
			continue
		}

		if bufPtr == nil {
			bufPtr = tcpBufPool.Get().(*[]byte)
		}
		buf := *bufPtr
		n, rerr := src.Read(buf)
		if n > 0 {
			if nodeLim != nil {
				if err := nodeLim.Wait(n); err != nil {
					return
				}
			}
			if userLim != nil {
				if err := userLim.Wait(n); err != nil {
					return
				}
			}
			wn, werr := writeFull(dst, buf[:n])
			if wn > 0 && byteCounter != nil {
				byteCounter.Add(int64(wn))
			}
			if werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func writeFull(w io.Writer, b []byte) (int, error) {
	written := 0
	for written < len(b) {
		n, err := w.Write(b[written:])
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (s *Server) handleUDPAssociate(ctrlConn net.Conn, ident authIdentity) {
	remoteRelay, err := ident.upstream.OpenUDP(s.ctx)
	if err != nil {
		_ = writeSocks5Reply(ctrlConn, socks5ReplyForErr(err, socks5RepServerFailure), net.IPv4zero, 0)
		return
	}
	defer remoteRelay.Close()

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
	_ = clientUDP.SetReadBuffer(1 << 20)
	_ = clientUDP.SetWriteBuffer(1 << 20)

	relayPort := clientUDP.LocalAddr().(*net.UDPAddr).Port
	if err := writeSocks5Reply(ctrlConn, socks5RepSuccess, bindIP, relayPort); err != nil {
		return
	}

	storage, nodeRx, nodeTx, userRx, userTx := s.sessionControls(ident)

	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = ctrlConn.Close()
			_ = clientUDP.Close()
			_ = remoteRelay.Close()
		})
	}
	if userRx != nil {
		defer userRx.Track(&udpCloser{fn: closeAll})()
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

	var clientAddr atomic.Pointer[net.UDPAddr]

	// Client -> Upstream (zero heap allocation on IPv4/IPv6 hot path).
	go func() {
		defer wg.Done()
		defer closeAll()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := (*bufPtr)[:udpBufSize]
		var lastDeadline time.Time
		for {
			now := time.Now()
			if now.Sub(lastDeadline) >= udpDeadlineRefreshPeriod {
				_ = clientUDP.SetReadDeadline(now.Add(udpIdleTimeout))
				lastDeadline = now
			}
			n, from, err := clientUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if clientAddr.Load() == nil {
				cp := *from
				clientAddr.Store(&cp)
			}

			dstIP, dstDomain, dstPort, hdrLen, err := parseSocks5UDPDatagram(buf[:n])
			if err != nil {
				continue
			}
			payloadLen := n - hdrLen
			if !allowUDP(payloadLen, nodeRx, userRx) {
				if userRx != nil && userRx.Closed() {
					return
				}
				continue
			}
			if written, err := remoteRelay.SendTo(s.ctx, dstIP, dstDomain, dstPort, buf[:n], hdrLen); err == nil && storage != nil && written > 0 {
				storage.UpCounter.Add(int64(written))
			}
		}
	}()

	// Upstream -> Client (zero heap allocation: header written in-place into buf).
	go func() {
		defer wg.Done()
		defer closeAll()
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		buf := *bufPtr
		var lastDeadline time.Time
		for {
			now := time.Now()
			if now.Sub(lastDeadline) >= udpDeadlineRefreshPeriod {
				_ = remoteRelay.SetReadDeadline(now.Add(udpIdleTimeout))
				lastDeadline = now
			}
			start, end, payloadLen, err := remoteRelay.RecvFrom(buf)
			if err != nil {
				return
			}
			cAddr := clientAddr.Load()
			if cAddr == nil {
				continue
			}
			if !allowUDP(payloadLen, nodeTx, userTx) {
				if userTx != nil && userTx.Closed() {
					return
				}
				continue
			}
			if _, err := clientUDP.WriteToUDP(buf[start:end], cAddr); err == nil && storage != nil && payloadLen > 0 {
				storage.DownCounter.Add(int64(payloadLen))
			}
		}
	}()

	wg.Wait()
}

type udpCloser struct {
	fn func()
}

func (u *udpCloser) Close() error {
	u.fn()
	return nil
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

// parseSocks5UDPDatagram parses an RFC 1928 UDP datagram header in-place with
// zero heap allocation for IPv4/IPv6 addresses.
func parseSocks5UDPDatagram(pkt []byte) (ip net.IP, domain string, port int, hdrLen int, err error) {
	if len(pkt) <= 6 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return nil, "", 0, 0, fmt.Errorf("invalid socks5 udp datagram")
	}
	atyp := pkt[3]
	off := 4
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+4+2 {
			return nil, "", 0, 0, fmt.Errorf("short ipv4 udp header")
		}
		ip = net.IP(pkt[off : off+4])
		off += 4
	case socks5AtypIPv6:
		if len(pkt) < off+16+2 {
			return nil, "", 0, 0, fmt.Errorf("short ipv6 udp header")
		}
		ip = net.IP(pkt[off : off+16])
		off += 16
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return nil, "", 0, 0, fmt.Errorf("short domain udp header")
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return nil, "", 0, 0, fmt.Errorf("short domain udp header")
		}
		domain = string(pkt[off : off+dlen])
		off += dlen
	default:
		return nil, "", 0, 0, errUnsupportedAtyp{atyp: atyp}
	}
	port = int(binary.BigEndian.Uint16(pkt[off : off+2]))
	off += 2
	return ip, domain, port, off, nil
}

// writeSocks5UDPHeaderInPlace writes the 10-byte IPv4 or 22-byte IPv6 RFC 1928
// UDP header right-aligned at the end of dst (which has length >= 22) and
// returns the header length written. Zero heap allocations.
func writeSocks5UDPHeaderInPlace(dst []byte, addr *net.UDPAddr) int {
	if ip4 := addr.IP.To4(); ip4 != nil {
		start := len(dst) - 10
		dst[start] = 0
		dst[start+1] = 0
		dst[start+2] = 0
		dst[start+3] = socks5AtypIPv4
		copy(dst[start+4:start+8], ip4)
		binary.BigEndian.PutUint16(dst[start+8:start+10], uint16(addr.Port))
		return 10
	}
	start := len(dst) - 22
	dst[start] = 0
	dst[start+1] = 0
	dst[start+2] = 0
	dst[start+3] = socks5AtypIPv6
	copy(dst[start+4:start+20], addr.IP.To16())
	binary.BigEndian.PutUint16(dst[start+20:start+22], uint16(addr.Port))
	return 22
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
