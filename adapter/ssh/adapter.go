package ssh

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const (
	sshHandshakeTimeout       = 15 * time.Second
	sshServerVersion          = "SSH-2.0-OpenSSH_9.6"
	maxChannelsPerSession     = 1024
	dummyPasswordCompareToken = "mini-agent-shell-ssh-constant-time-dummy-secret"
)

func init() {
	core.RegisterDriver(NewDriver(), "ssh-tunnel")
}

// Driver implements core.Driver for mini-agent-shell's built-in native SSH
// tunnel server (`-core ssh`), supporting dynamic hot user sync, instant session
// kick, per-inbound SOCKS5/direct chaining, and per-user traffic & rate control.
type Driver struct{}

var _ core.Driver = Driver{}

func NewDriver() Driver {
	return Driver{}
}

func (Driver) Name() string {
	return "ssh"
}

func (Driver) DefaultNodeType() string {
	return "ssh"
}

func (Driver) DefaultInboundTag() string {
	return defaultInboundTag
}

func (Driver) Capabilities() core.BuildCapabilities {
	return core.BuildCapabilities{
		BuildID:        "native-ssh",
		CoreType:       "ssh",
		Mode:           "native",
		SSHInbound:     true,
		DirectOutbound: true,
		UserRateLimit:  true,
	}
}

func (Driver) MarshalConfig(ir core.ConfigIR) ([]byte, error) {
	return MarshalConfigIR(ir)
}

func (Driver) NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (core.Engine, error) {
	return NewEngine(opts, hook)
}

// directTCPIPPayload is the RFC 4254 Section 7.2 "direct-tcpip" channel open payload.
type directTCPIPPayload struct {
	DestHost string
	DestPort uint32
	OrigHost string
	OrigPort uint32
}

// sshSession tracks an authenticated ssh.Conn and all live outbound connections
// spawned by its multiplexed channels so instant kick / Close() tears down both
// the SSH transport and any blocked upstream reads immediately.
type sshSession struct {
	conn           gossh.Conn
	activeChannels atomic.Int32

	mu        sync.Mutex
	closed    bool
	upstreams map[net.Conn]struct{}
}

func newSSHSession(conn gossh.Conn) *sshSession {
	return &sshSession{
		conn:      conn,
		upstreams: make(map[net.Conn]struct{}),
	}
}

func (s *sshSession) trackUpstream(c net.Conn) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.upstreams[c] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *sshSession) untrackUpstream(c net.Conn) {
	s.mu.Lock()
	delete(s.upstreams, c)
	s.mu.Unlock()
}

func (s *sshSession) closeAll() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	ups := s.upstreams
	s.upstreams = nil
	s.mu.Unlock()

	_ = s.conn.Close()
	for c := range ups {
		_ = c.Close()
	}
}

type inboundRuntime struct {
	cfg      InboundConfig
	ln       net.Listener
	upstream sshUpstreamDialer
	signer   gossh.Signer

	mu       sync.RWMutex
	closed   bool
	users    map[string]string                   // username -> expectedPassword
	sessions map[string]map[*sshSession]struct{} // username -> active SSH sessions
}

func (inl *inboundRuntime) authenticate(conn gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
	username := conn.User()
	inl.mu.RLock()
	expected, ok := inl.users[username]
	closed := inl.closed
	inl.mu.RUnlock()

	pwHash := sha256.Sum256(password)
	if closed || !ok || username == "" {
		dummyHash := sha256.Sum256([]byte(dummyPasswordCompareToken))
		_ = subtle.ConstantTimeCompare(pwHash[:], dummyHash[:])
		return nil, errors.New("authentication failed")
	}

	expBytes := []byte(expected)
	expHash := sha256.Sum256(expBytes)
	hashMatch := subtle.ConstantTimeCompare(pwHash[:], expHash[:])
	rawMatch := subtle.ConstantTimeCompare(password, expBytes)
	if (hashMatch & rawMatch) != 1 {
		return nil, errors.New("authentication failed")
	}

	return &gossh.Permissions{
		Extensions: map[string]string{
			"user":    username,
			"pw_hash": hex.EncodeToString(pwHash[:]),
		},
	}, nil
}

func (inl *inboundRuntime) registerSession(username, pwHashHex string, sess *sshSession) bool {
	inl.mu.Lock()
	if inl.closed {
		inl.mu.Unlock()
		sess.closeAll()
		return false
	}
	expected, ok := inl.users[username]
	if !ok {
		inl.mu.Unlock()
		sess.closeAll()
		return false
	}
	expHash := sha256.Sum256([]byte(expected))
	if subtle.ConstantTimeCompare([]byte(pwHashHex), []byte(hex.EncodeToString(expHash[:]))) != 1 {
		inl.mu.Unlock()
		sess.closeAll()
		return false
	}
	set := inl.sessions[username]
	if set == nil {
		set = make(map[*sshSession]struct{})
		inl.sessions[username] = set
	}
	set[sess] = struct{}{}
	inl.mu.Unlock()
	return true
}

func (inl *inboundRuntime) unregisterSession(username string, sess *sshSession) {
	inl.mu.Lock()
	if set := inl.sessions[username]; set != nil {
		delete(set, sess)
		if len(set) == 0 {
			delete(inl.sessions, username)
		}
	}
	inl.mu.Unlock()
}

func (inl *inboundRuntime) applyUsers(users []panelapi.User) {
	nextCreds := make(map[string]string, len(users))
	for _, u := range users {
		username := resolveSSHUsername(u)
		pass := firstNonEmpty(u.Password, u.UUID)
		if username == "" || pass == "" {
			continue
		}
		if _, dup := nextCreds[username]; dup {
			continue
		}
		nextCreds[username] = pass
	}

	var toKick []*sshSession
	inl.mu.Lock()
	for activeUser, sessSet := range inl.sessions {
		nextPass, keep := nextCreds[activeUser]
		oldPass := inl.users[activeUser]
		if !keep || subtle.ConstantTimeCompare([]byte(oldPass), []byte(nextPass)) != 1 {
			for sess := range sessSet {
				toKick = append(toKick, sess)
			}
			delete(inl.sessions, activeUser)
		}
	}
	inl.users = nextCreds
	inl.mu.Unlock()

	for _, sess := range toKick {
		sess.closeAll()
	}
}

func (inl *inboundRuntime) shutdown() {
	var allSessions []*sshSession
	inl.mu.Lock()
	inl.closed = true
	for _, sessSet := range inl.sessions {
		for sess := range sessSet {
			allSessions = append(allSessions, sess)
		}
	}
	inl.sessions = make(map[string]map[*sshSession]struct{})
	inl.mu.Unlock()

	_ = inl.ln.Close()
	for _, sess := range allSessions {
		sess.closeAll()
	}
}

// Engine runs one or more native SSH direct-tcpip tunnel listeners in-process.
type Engine struct {
	opts      core.AttachOptions
	hook      *core.TrafficHook
	customCfg *Config
	routes    map[string]sshUpstreamDialer

	mu           sync.Mutex
	started      bool
	closed       bool
	hostSigner   gossh.Signer
	inbounds     map[string]*inboundRuntime
	inboundOrder []string
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
}

var _ core.Engine = (*Engine)(nil)

func NewEngine(opts core.AttachOptions, hook *core.TrafficHook) (*Engine, error) {
	routes := make(map[string]sshUpstreamDialer, len(opts.Upstreams))
	for ref, raw := range opts.Upstreams {
		up, err := parseSSHUpstream(raw)
		if err != nil {
			return nil, err
		}
		routes[ref] = up
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{
		routes:   routes,
		opts:     opts,
		hook:     hook,
		inbounds: make(map[string]*inboundRuntime),
		ctx:      ctx,
		cancel:   cancel,
	}, nil
}

// NewEngineFromConfig constructs an Engine directly from an in-memory Config.
func NewEngineFromConfig(cfg Config, opts core.AttachOptions, hook *core.TrafficHook) (*Engine, error) {
	cp := cfg
	cp.Inbounds = append([]InboundConfig(nil), cfg.Inbounds...)
	e, err := NewEngine(opts, hook)
	if err != nil {
		return nil, err
	}
	e.customCfg = &cp
	return e, nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed {
		return errors.New("ssh engine is closed")
	}
	if e.started {
		return nil
	}

	var cfg Config
	if e.customCfg != nil {
		norm, err := normalizeConfig(*e.customCfg, e.opts)
		if err != nil {
			return err
		}
		cfg = norm
	} else {
		cfgPath := strings.TrimSpace(e.opts.ConfigPath)
		if cfgPath == "" {
			if _, err := os.Stat(defaultConfigPath); err == nil {
				cfgPath = defaultConfigPath
			}
		}
		if cfgPath == "" {
			return fmt.Errorf("ssh adapter requires -config <path> (or -topology to generate one)")
		}
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			return fmt.Errorf("read ssh config %q: %w", cfgPath, err)
		}
		norm, err := parseAndNormalizeConfig(raw, e.opts)
		if err != nil {
			return err
		}
		cfg = norm
	}

	var local gossh.Signer
	opened := make([]*inboundRuntime, 0, len(cfg.Inbounds))
	order := make([]string, 0, len(cfg.Inbounds))
	byTag := make(map[string]*inboundRuntime, len(cfg.Inbounds))

	for _, inbCfg := range cfg.Inbounds {
		var signer gossh.Signer
		var err error
		if inbCfg.HostPrivateKey != "" {
			signer, err = parseHostPrivateKey(inbCfg.HostPrivateKey)
		} else {
			if local == nil {
				local, err = LoadOrCreateHostKey(cfg.HostKeyPath)
			}
			signer = local
		}
		if err != nil {
			for _, prev := range opened {
				_ = prev.ln.Close()
			}
			return err
		}
		up, err := parseSSHUpstream(inbCfg.Upstream)
		if err != nil {
			for _, prev := range opened {
				_ = prev.ln.Close()
			}
			return fmt.Errorf("ssh inbound %q upstream: %w", inbCfg.Tag, err)
		}
		listenAddr := net.JoinHostPort(inbCfg.Listen, strconv.Itoa(inbCfg.Port))
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			for _, prev := range opened {
				_ = prev.ln.Close()
			}
			return fmt.Errorf("listen ssh inbound %q (%s): %w", inbCfg.Tag, listenAddr, err)
		}
		if ta, ok := ln.Addr().(*net.TCPAddr); ok && inbCfg.Port == 0 {
			inbCfg.Port = ta.Port
		}
		rt := &inboundRuntime{
			cfg:      inbCfg,
			ln:       ln,
			upstream: up,
			signer:   signer,
			users:    make(map[string]string),
			sessions: make(map[string]map[*sshSession]struct{}),
		}
		opened = append(opened, rt)
		byTag[inbCfg.Tag] = rt
		order = append(order, inbCfg.Tag)
	}

	e.hostSigner = opened[0].signer
	e.inbounds = byTag
	e.inboundOrder = order
	e.started = true

	log.Printf("ssh server started: inbounds=%v", order)

	for _, rt := range opened {
		e.wg.Add(1)
		go e.acceptLoop(rt)
	}
	return nil
}

func (e *Engine) SSHPublicKeys() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.inboundOrder))
	for _, tag := range e.inboundOrder {
		pub := e.inbounds[tag].signer.PublicKey()
		out = append(out, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub))))
	}
	return out
}
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		e.wg.Wait()
		return nil
	}
	e.closed = true
	e.cancel()
	rts := make([]*inboundRuntime, 0, len(e.inbounds))
	for _, tag := range e.inboundOrder {
		if rt := e.inbounds[tag]; rt != nil {
			rts = append(rts, rt)
		}
	}
	e.mu.Unlock()

	for _, rt := range rts {
		rt.shutdown()
	}
	e.wg.Wait()
	return nil
}

func (e *Engine) InboundTags() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.inboundOrder))
	copy(out, e.inboundOrder)
	return out
}

// BoundAddr returns the bound TCP host:port of a started inbound listener.
func (e *Engine) BoundAddr(tag string) string {
	e.mu.Lock()
	rt := e.inbounds[tag]
	e.mu.Unlock()
	if rt == nil || rt.ln == nil {
		return ""
	}
	return rt.ln.Addr().String()
}

// HostPublicKeyAuthorized returns the OpenSSH authorized_keys representation
// (e.g. "ssh-ed25519 AAAA...") of the active host key once Start() succeeds.
func (e *Engine) HostPublicKeyAuthorized() string {
	e.mu.Lock()
	signer := e.hostSigner
	e.mu.Unlock()
	if signer == nil {
		return ""
	}
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))
}

func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, _ map[string]map[int]panelapi.User) error {
	e.mu.Lock()
	if !e.started {
		e.mu.Unlock()
		return errors.New("ssh adapter not started")
	}
	rts := make([]*inboundRuntime, 0, len(e.inboundOrder))
	for _, tag := range e.inboundOrder {
		if rt := e.inbounds[tag]; rt != nil {
			rts = append(rts, rt)
		}
	}
	e.mu.Unlock()

	for _, rt := range rts {
		rt.applyUsers(usersByInbound[rt.cfg.Tag])
	}
	return nil
}

// PollStats is a no-op because per-inbound per-user uplink and downlink bytes
// are accounted directly via TrafficHook.WrapConn on every SSH channel.
func (e *Engine) PollStats(_ context.Context) error {
	return nil
}

func (e *Engine) acceptLoop(inl *inboundRuntime) {
	defer e.wg.Done()
	for {
		rawConn, err := inl.ln.Accept()
		if err != nil {
			if e.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			return
		}
		e.wg.Add(1)
		go e.serveConn(inl, rawConn)
	}
}

func (e *Engine) serveConn(inl *inboundRuntime, rawConn net.Conn) {
	defer e.wg.Done()
	defer rawConn.Close()
	stop := context.AfterFunc(e.ctx, func() { _ = rawConn.Close() })
	defer stop()

	_ = rawConn.SetDeadline(time.Now().Add(sshHandshakeTimeout))
	srvCfg := &gossh.ServerConfig{
		ServerVersion:    sshServerVersion,
		MaxAuthTries:     3,
		PasswordCallback: inl.authenticate,
	}
	srvCfg.AddHostKey(inl.signer)

	sc, chans, reqs, err := gossh.NewServerConn(rawConn, srvCfg)
	if err != nil {
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	var authedUser, pwHash string
	if sc.Permissions != nil && sc.Permissions.Extensions != nil {
		authedUser = sc.Permissions.Extensions["user"]
		pwHash = sc.Permissions.Extensions["pw_hash"]
	}
	if authedUser == "" {
		authedUser = sc.User()
	}

	sess := newSSHSession(sc)
	if !inl.registerSession(authedUser, pwHash, sess) {
		return
	}
	defer func() {
		inl.unregisterSession(authedUser, sess)
		sess.closeAll()
	}()

	go gossh.DiscardRequests(reqs)

	var chanWG sync.WaitGroup
	for newChannel := range chans {
		if newChannel.ChannelType() != "direct-tcpip" {
			_ = newChannel.Reject(gossh.Prohibited, "only direct-tcpip is permitted")
			continue
		}
		if sess.activeChannels.Add(1) > maxChannelsPerSession {
			sess.activeChannels.Add(-1)
			_ = newChannel.Reject(gossh.ResourceShortage, "too many concurrent channels")
			continue
		}
		chanWG.Add(1)
		go func(nc gossh.NewChannel) {
			defer chanWG.Done()
			defer sess.activeChannels.Add(-1)
			e.handleDirectTCPIP(inl, sess, authedUser, nc)
		}(newChannel)
	}
	sess.closeAll()
	chanWG.Wait()
}

func (e *Engine) handleDirectTCPIP(inl *inboundRuntime, sess *sshSession, authedUser string, newChannel gossh.NewChannel) {
	var payload directTCPIPPayload
	if err := gossh.Unmarshal(newChannel.ExtraData(), &payload); err != nil {
		_ = newChannel.Reject(gossh.ConnectionFailed, "malformed direct-tcpip payload")
		return
	}

	dstHost, dstPort, err := validateClientTarget(payload.DestHost, payload.DestPort)
	if err != nil {
		if errors.Is(err, errProhibitedTarget) {
			_ = newChannel.Reject(gossh.Prohibited, err.Error())
		} else {
			_ = newChannel.Reject(gossh.ConnectionFailed, err.Error())
		}
		return
	}

	up, tag := inl.upstream, inl.cfg.Tag
	if len(e.routes) > 0 {
		id, ref, ob, relay, ok := e.hook.Users().ResolveRoute(tag, authedUser)
		up = e.routes[ref]
		if !ok || up == nil {
			_ = newChannel.Reject(gossh.Prohibited, "unavailable egress route")
			return
		}
		tag, authedUser = core.TrafficTag(tag, ob), strconv.Itoa(id)
		if relay {
			authedUser = "__relay__"
		}
	}
	dialCtx, cancel := context.WithTimeout(e.ctx, dialUpstreamTimeout)
	upConn, err := up.DialTCP(dialCtx, dstHost, dstPort)
	cancel()
	if err != nil {
		if errors.Is(err, errProhibitedTarget) {
			_ = newChannel.Reject(gossh.Prohibited, err.Error())
		} else {
			_ = newChannel.Reject(gossh.ConnectionFailed, "upstream connect failed")
		}
		return
	}
	if !sess.trackUpstream(upConn) {
		_ = newChannel.Reject(gossh.ConnectionFailed, "session closed")
		return
	}
	defer func() {
		sess.untrackUpstream(upConn)
		_ = upConn.Close()
	}()

	ch, chReqs, err := newChannel.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go gossh.DiscardRequests(chReqs)

	var clientConn net.Conn = &sshChannelConn{
		Channel:    ch,
		localAddr:  sess.conn.LocalAddr(),
		remoteAddr: sess.conn.RemoteAddr(),
	}
	if e.hook != nil {
		clientConn = e.hook.WrapConn(clientConn, tag, authedUser)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream (uplink: clientConn.Read increments UpCounter & rx limiters)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		halfCloseWrite(upConn)
	}()

	// Upstream -> Client (downlink: clientConn.Write increments DownCounter & tx limiters)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		_ = ch.CloseWrite()
	}()

	wg.Wait()
}

type sshChannelConn struct {
	gossh.Channel
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *sshChannelConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *sshChannelConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *sshChannelConn) SetDeadline(_ time.Time) error      { return nil }
func (c *sshChannelConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *sshChannelConn) SetWriteDeadline(_ time.Time) error { return nil }

type tcpCloseWriter interface {
	CloseWrite() error
}

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(tcpCloseWriter); ok {
		_ = cw.CloseWrite()
	}
}
