//go:build !minimal || with_shadowsocks_outbound

package mieru

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/enfein/mieru/v3/apis/model"
	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowimpl"
	M "github.com/sagernet/sing/common/metadata"
)

const ShadowsocksOutboundBuildEnabled = true

type shadowsocksOutbound struct {
	serverAddr string
	method     shadowsocks.Method
	dialer     net.Dialer
}

func newShadowsocksOutbound(spec outboundSpec) (outboundDialer, error) {
	if spec.Server == "" || spec.Port <= 0 || spec.Port > 65535 || spec.Method == "" || spec.Password == "" {
		return nil, fmt.Errorf("shadowsocks outbound %q requires server, port, method, and password", spec.Tag)
	}
	method, err := shadowimpl.FetchMethod(spec.Method, spec.Password, time.Now)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks outbound %q init method %q: %w", spec.Tag, spec.Method, err)
	}
	return &shadowsocksOutbound{
		serverAddr: net.JoinHostPort(spec.Server, strconv.Itoa(spec.Port)),
		method:     method,
		dialer:     net.Dialer{Timeout: 10 * time.Second},
	}, nil
}

func (s *shadowsocksOutbound) IsBlock() bool { return false }

func (s *shadowsocksOutbound) DialTCP(ctx context.Context, dst model.AddrSpec) (net.Conn, error) {
	rawConn, err := s.dialer.DialContext(ctx, "tcp", s.serverAddr)
	if err != nil {
		return nil, err
	}
	dest := socksaddrFromModel(dst)
	ssConn, err := s.method.DialConn(rawConn, dest)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return ssConn, nil
}

func (s *shadowsocksOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	rawUDP, err := s.dialer.DialContext(ctx, "udp", s.serverAddr)
	if err != nil {
		return nil, err
	}
	return s.method.DialPacketConn(rawUDP), nil
}

func socksaddrFromModel(dst model.AddrSpec) M.Socksaddr {
	if dst.FQDN != "" {
		return M.Socksaddr{Fqdn: dst.FQDN, Port: uint16(dst.Port)}
	}
	return M.ParseSocksaddrHostPort(dst.IP.String(), uint16(dst.Port))
}
