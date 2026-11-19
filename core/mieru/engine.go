package mieru

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mierucommon "github.com/enfein/mieru/v3/pkg/common"
	mierulog "github.com/enfein/mieru/v3/pkg/log"
	"github.com/enfein/mieru/v3/pkg/protocol"
	"google.golang.org/protobuf/proto"
)

const (
	defaultTCPIdleTimeout = 5 * time.Minute
	defaultUDPIdleTimeout = 2 * time.Minute
	tcpCopyBufSize        = 16 * 1024
	maxUDPHeaderLen       = 262
	udpPacketBufSize      = 65536
)

var (
	initLogOnce sync.Once

	tcpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, tcpCopyBufSize)
			return &b
		},
	}

	udpReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, maxUDPHeaderLen+udpPacketBufSize)
			return &b
		},
	}
)

type outboundDialer interface {
	IsBlock() bool
	DialTCP(ctx context.Context, dst model.AddrSpec) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
}

type directOutbound struct {
	dialer net.Dialer
}

func (d *directOutbound) IsBlock() bool { return false }

func (d *directOutbound) DialTCP(ctx context.Context, dst model.AddrSpec) (net.Conn, error) {
	return d.dialer.DialContext(ctx, "tcp", dst.String())
}

func (d *directOutbound) ListenPacket(_ context.Context) (net.PacketConn, error) {
	return net.ListenUDP("udp", nil)
}

type blockOutbound struct{}

func (blockOutbound) IsBlock() bool { return true }
func (blockOutbound) DialTCP(_ context.Context, _ model.AddrSpec) (net.Conn, error) {
	return nil, errors.New("blocked by routing rule")
}
func (blockOutbound) ListenPacket(_ context.Context) (net.PacketConn, error) {
	return nil, errors.New("blocked by routing rule")
}

type mieruInbound struct {
	tag           string
	mux           *protocol.Mux
	outbound      outboundDialer
	bootstrapUser string
	mu            sync.Mutex
	usersSynced   bool
}

// Engine implements core.Engine backed by enfein/mieru/v3's protocol.Mux.
type Engine struct {
	hook        *core.TrafficHook
	inbounds    []*mieruInbound
	inboundTags []string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	started bool
	closed  bool
}

var _ core.Engine = (*Engine)(nil)

func silenceMieruLog() {
	initLogOnce.Do(func() {
		mierulog.SetFormatter(&mierulog.NilFormatter{})
		mierulog.SetLevel("FATAL")
	})
}

func NewEngineFromFile(path string, hook *core.TrafficHook) (*Engine, error) {
	cfg, err := LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	return NewEngine(cfg, hook)
}

func NewEngineFromBytes(data []byte, hook *core.TrafficHook) (*Engine, error) {
	cfg, err := LoadConfigBytes(data)
	if err != nil {
		return nil, err
	}
	return NewEngine(cfg, hook)
}

func NewEngine(cfg *parsedConfig, hook *core.TrafficHook) (*Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("mieru config is nil")
	}
	silenceMieruLog()

	outbounds := make(map[string]outboundDialer, len(cfg.Outbounds))
	for tag, spec := range cfg.Outbounds {
		switch spec.Protocol {
		case "direct":
			outbounds[tag] = &directOutbound{dialer: net.Dialer{Timeout: 10 * time.Second}}
		case "block":
			outbounds[tag] = blockOutbound{}
		case "shadowsocks":
			d, err := newShadowsocksOutbound(spec)
			if err != nil {
				return nil, err
			}
			outbounds[tag] = d
		default:
			return nil, fmt.Errorf("unsupported outbound %q protocol %q", tag, spec.Protocol)
		}
	}

	defaultOut, ok := outbounds[cfg.Final]
	if !ok {
		defaultOut = &directOutbound{dialer: net.Dialer{Timeout: 10 * time.Second}}
	}

	ctx, cancel := context.WithCancel(context.Background())
	inbounds := make([]*mieruInbound, 0, len(cfg.Inbounds))
	tags := make([]string, 0, len(cfg.Inbounds))

	cleanup := func() {
		cancel()
		for _, in := range inbounds {
			_ = in.mux.Close()
		}
	}

	for _, spec := range cfg.Inbounds {
		tp, err := trafficpattern.NewConfig(spec.TrafficPattern)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("inbound %q traffic pattern: %w", spec.Tag, err)
		}
		idleTimeout := defaultTCPIdleTimeout
		if spec.TCPIdleTimeout != "" {
			d, err := appctlcommon.ParseServerTCPIdleTimeout(spec.TCPIdleTimeout)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("inbound %q tcpIdleTimeout: %w", spec.Tag, err)
			}
			idleTimeout = d
		}
		mtu := mierucommon.DefaultMTU
		if spec.MTU > 0 {
			mtu = spec.MTU
		}
		endpoints, err := appctlcommon.AddrPortToUnderlayProperties(spec.Listen, spec.PortBindings, mtu)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("inbound %q endpoints: %w", spec.Tag, err)
		}

		mux := protocol.NewMux(false).
			SetTrafficPattern(tp).
			SetServerUserHintIsMandatory(spec.UserHintIsMandatory).
			SetServerTCPIdleTimeout(idleTimeout)

		var bootstrapUser string
		usersSynced := false
		if len(spec.Users) > 0 {
			mux.SetServerUsers(appctlcommon.UserListToMap(spec.Users))
			usersSynced = true
		} else {
			// protocol.Mux.Start() requires at least one registered user before binding sockets.
			// Seed an unguessable 256-bit random placeholder that is rejected on accept and
			// atomically replaced on the first ApplyUsersByInbound call.
			uName, uPass, err := randomBootstrapCredential()
			if err != nil {
				_ = mux.Close()
				cleanup()
				return nil, fmt.Errorf("generate bootstrap credential: %w", err)
			}
			bootstrapUser = uName
			mux.SetServerUsers(map[string]*appctlpb.User{
				uName: {
					Name:     proto.String(uName),
					Password: proto.String(uPass),
				},
			})
		}
		mux.SetEndpoints(endpoints)

		outDialer := defaultOut
		if outTag, routed := cfg.Routes[spec.Tag]; routed {
			if d, exists := outbounds[outTag]; exists {
				outDialer = d
			} else {
				_ = mux.Close()
				cleanup()
				return nil, fmt.Errorf("inbound %q routes to unknown outbound %q", spec.Tag, outTag)
			}
		}

		inbounds = append(inbounds, &mieruInbound{
			tag:           spec.Tag,
			mux:           mux,
			outbound:      outDialer,
			bootstrapUser: bootstrapUser,
			usersSynced:   usersSynced,
		})
		tags = append(tags, spec.Tag)
	}

	return &Engine{
		hook:        hook,
		inbounds:    inbounds,
		inboundTags: tags,
		ctx:         ctx,
		cancel:      cancel,
	}, nil
}

func randomBootstrapCredential() (string, string, error) {
	var b [40]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	return "__boot_" + hex.EncodeToString(b[:8]), hex.EncodeToString(b[8:40]), nil
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("mieru engine is closed")
	}
	if e.started {
		return nil
	}
	for i, in := range e.inbounds {
		if err := in.mux.Start(); err != nil {
			for j := 0; j < i; j++ {
				_ = e.inbounds[j].mux.Close()
			}
			return fmt.Errorf("start mieru inbound %q: %w", in.tag, err)
		}
	}
	e.started = true
	for _, in := range e.inbounds {
		e.wg.Add(1)
		go e.acceptLoop(in)
	}
	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.cancel()
	for _, in := range e.inbounds {
		_ = in.mux.Close()
	}
	e.mu.Unlock()
	e.wg.Wait()
	return nil
}

func (e *Engine) InboundTags() []string {
	out := make([]string, len(e.inboundTags))
	copy(out, e.inboundTags)
	return out
}

// ApplyUsersByInbound atomically updates each Mieru inbound's server user registry
// without disconnecting live sessions. Speed-limit-only changes skip SetServerUsers
// completely to avoid unnecessary key derivation and source-cache reallocation.
func (e *Engine) ApplyUsersByInbound(usersByInbound map[string][]panelapi.User, oldByInbound map[string]map[int]panelapi.User) error {
	for _, in := range e.inbounds {
		next := usersByInbound[in.tag]
		old := oldByInbound[in.tag]
		if old == nil {
			old = map[int]panelapi.User{}
		}
		removed, added := core.UserChanges(old, next)

		in.mu.Lock()
		if in.usersSynced && len(removed) == 0 && len(added) == 0 {
			in.mu.Unlock()
			continue
		}
		userMap := make(map[string]*appctlpb.User, len(next))
		for _, u := range next {
			name := resolveMieruUsername(u)
			pass := firstNonEmpty(u.Password, u.UUID)
			if name == "" || pass == "" {
				continue
			}
			if len(name) > constant.MaxUserNameLen || len(pass) > 64 {
				continue
			}
			userMap[name] = &appctlpb.User{
				Name:     proto.String(name),
				Password: proto.String(pass),
			}
		}
		in.mux.SetServerUsers(userMap)
		in.usersSynced = true
		in.mu.Unlock()
	}
	return nil
}

// resolveMieruUsername picks the client-facing Mieru username:
//   - If an explicit non-numeric Name was provided (e.g. local users.json or custom email), use Name.
//   - Otherwise use UUID (matching Xboard's ClashMeta.php buildMieru where username == password == UUID).
//   - Fallback to numeric user ID string.
func resolveMieruUsername(u panelapi.User) string {
	idStr := ""
	if u.ID > 0 {
		idStr = strconv.Itoa(u.ID)
	}
	if u.Name != "" && u.Name != idStr {
		return u.Name
	}
	if u.UUID != "" {
		return u.UUID
	}
	return idStr
}

func (e *Engine) acceptLoop(in *mieruInbound) {
	defer e.wg.Done()
	for {
		conn, err := in.mux.Accept()
		if err != nil {
			return
		}
		go e.handleConn(in, conn)
	}
}

func (e *Engine) handleConn(in *mieruInbound, rawConn net.Conn) {
	defer rawConn.Close()

	// Read the SOCKS5 request BEFORE reading UserContext.UserName():
	// mieru's protocol.Session populates s.userName asynchronously inside its
	// segment input loop, so reading the first payload guarantees UserName()
	// has been published (matching official mita pkg/socks5/socks5.go).
	_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	req := &model.Request{}
	if err := req.ReadFromSocks5(rawConn); err != nil {
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	var userName string
	if uc, ok := rawConn.(apicommon.UserContext); ok {
		userName = uc.UserName()
	}
	if userName == "" || (in.bootstrapUser != "" && userName == in.bootstrapUser) {
		return
	}

	conn := rawConn
	if e.hook != nil {
		conn = e.hook.WrapConn(rawConn, in.tag, userName)
	}

	if in.outbound.IsBlock() {
		_ = model.WriteSocks5Response(conn, constant.Socks5ReplyNotAllowedByRuleSet, zeroBindAddr())
		return
	}

	switch req.Command {
	case constant.Socks5ConnectCmd:
		e.handleTCPConnect(conn, req, in.outbound)
	case constant.Socks5UDPAssociateCmd:
		e.handleUDPAssociate(conn, in.outbound)
	default:
		_ = model.WriteSocks5Response(conn, constant.Socks5ReplyCommandNotSupported, zeroBindAddr())
	}
}

func (e *Engine) handleTCPConnect(clientConn net.Conn, req *model.Request, out outboundDialer) {
	dialCtx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	target, err := out.DialTCP(dialCtx, req.DstAddr)
	cancel()
	if err != nil {
		replyCode := uint8(constant.Socks5ReplyHostUnreachable)
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "refused") {
			replyCode = constant.Socks5ReplyConnectionRefused
		} else if strings.Contains(msg, "network is unreachable") {
			replyCode = constant.Socks5ReplyNetworkUnreachable
		}
		_ = model.WriteSocks5Response(clientConn, replyCode, zeroBindAddr())
		return
	}
	defer target.Close()

	bind := zeroBindAddr()
	if ta, ok := target.LocalAddr().(*net.TCPAddr); ok && ta != nil {
		bind = model.AddrSpec{IP: ta.IP, Port: ta.Port}
	}
	if err := model.WriteSocks5Response(clientConn, constant.Socks5ReplySuccess, bind); err != nil {
		return
	}
	bidiCopy(clientConn, target)
}

func (e *Engine) handleUDPAssociate(clientConn net.Conn, out outboundDialer) {
	pktConn, err := out.ListenPacket(e.ctx)
	if err != nil {
		_ = model.WriteSocks5Response(clientConn, constant.Socks5ReplyServerFailure, zeroBindAddr())
		return
	}
	defer pktConn.Close()

	bindPort := 0
	if ua, ok := pktConn.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		bindPort = ua.Port
	}
	bind := model.AddrSpec{IP: net.IPv4zero, Port: bindPort}
	if err := model.WriteSocks5Response(clientConn, constant.Socks5ReplySuccess, bind); err != nil {
		return
	}

	tunnel := apicommon.NewPacketOverStreamTunnel(clientConn)
	relayUDPAssociate(e.ctx, pktConn, tunnel)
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

func relayUDPAssociate(ctx context.Context, pktConn net.PacketConn, tunnel *apicommon.PacketOverStreamTunnel) {
	var addrMap sync.Map // map[string][]byte (resolved UDPAddr.String -> client SOCKS5 UDP header)
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = pktConn.Close()
			_ = tunnel.Close()
		})
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Outbound
	go func() {
		defer wg.Done()
		defer closeBoth()
		bufPtr := udpReadBufPool.Get().(*[]byte)
		defer udpReadBufPool.Put(bufPtr)
		buf := (*bufPtr)[:udpPacketBufSize]
		for {
			n, err := tunnel.Read(buf)
			if err != nil {
				return
			}
			dstSpec, headerLen, err := parseSocks5UDPHeader(buf[:n])
			if err != nil {
				return
			}
			udpAddr, err := resolveUDPAddrSpec(ctx, dstSpec)
			if err != nil {
				continue
			}
			headerCopy := make([]byte, headerLen)
			copy(headerCopy, buf[:headerLen])
			addrMap.Store(udpAddr.String(), headerCopy)
			_ = pktConn.SetReadDeadline(time.Now().Add(defaultUDPIdleTimeout))
			_, _ = pktConn.WriteTo(buf[headerLen:n], udpAddr)
		}
	}()

	// Outbound -> Client
	go func() {
		defer wg.Done()
		defer closeBoth()
		bufPtr := udpReadBufPool.Get().(*[]byte)
		defer udpReadBufPool.Put(bufPtr)
		buf := *bufPtr
		payload := buf[maxUDPHeaderLen:]
		for {
			_ = pktConn.SetReadDeadline(time.Now().Add(defaultUDPIdleTimeout))
			n, srcAddr, err := pktConn.ReadFrom(payload)
			if err != nil {
				return
			}
			var header []byte
			if v, ok := addrMap.Load(srcAddr.String()); ok {
				header = v.([]byte)
			} else {
				header = encodeSocks5UDPHeader(srcAddr)
				if len(header) == 0 {
					continue
				}
				addrMap.Store(srcAddr.String(), header)
			}
			if len(header) > maxUDPHeaderLen {
				continue
			}
			start := maxUDPHeaderLen - len(header)
			copy(buf[start:maxUDPHeaderLen], header)
			if _, err := tunnel.Write(buf[start : maxUDPHeaderLen+n]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
}

func parseSocks5UDPHeader(pkt []byte) (model.AddrSpec, int, error) {
	if len(pkt) <= 6 {
		return model.AddrSpec{}, 0, fmt.Errorf("short socks5 udp packet")
	}
	if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return model.AddrSpec{}, 0, fmt.Errorf("invalid socks5 udp header")
	}
	r := bytes.NewReader(pkt[3:])
	var dst model.AddrSpec
	if err := dst.ReadFromSocks5(r); err != nil {
		return model.AddrSpec{}, 0, err
	}
	headerLen := len(pkt) - r.Len()
	return dst, headerLen, nil
}

func encodeSocks5UDPHeader(addr net.Addr) []byte {
	var spec model.NetAddrSpec
	if err := spec.From(addr); err != nil {
		return nil
	}
	var b bytes.Buffer
	b.Write([]byte{0, 0, 0})
	if err := spec.AddrSpec.WriteToSocks5(&b); err != nil {
		return nil
	}
	return b.Bytes()
}

func resolveUDPAddrSpec(ctx context.Context, dst model.AddrSpec) (*net.UDPAddr, error) {
	if len(dst.IP) > 0 {
		return &net.UDPAddr{IP: dst.IP, Port: dst.Port}, nil
	}
	if dst.FQDN == "" {
		return nil, model.ErrUnrecognizedAddrType
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(resolveCtx, "ip", dst.FQDN)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("no IP found for %q", dst.FQDN)
	}
	return &net.UDPAddr{IP: ips[0], Port: dst.Port}, nil
}

func zeroBindAddr() model.AddrSpec {
	return model.AddrSpec{IP: net.IPv4zero, Port: 0}
}
