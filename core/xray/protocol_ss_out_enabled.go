//go:build with_shadowsocks_outbound || !minimal

package xray

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
)

const ShadowsocksOutboundBuildEnabled = true

type rawShadowsocksOutboundSettings struct {
	Address  string                 `json:"address"`
	Port     int                    `json:"port"`
	Method   string                 `json:"method"`
	Password string                 `json:"password"`
	UoT      bool                   `json:"uot"`
	Servers  []rawShadowsocksServer `json:"servers"`
}

type rawShadowsocksServer struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
	UoT      bool   `json:"uot"`
}

func buildShadowsocksOutbound(out rawOutboundConfig) (*serial.TypedMessage, error) {
	srv := rawShadowsocksServer{
		Address:  out.Server,
		Port:     out.ServerPort,
		Method:   out.Method,
		Password: out.Password,
	}
	if len(out.Settings) > 0 {
		var s rawShadowsocksOutboundSettings
		if err := json.Unmarshal(out.Settings, &s); err != nil {
			return nil, fmt.Errorf("parse shadowsocks outbound settings: %w", err)
		}
		if len(s.Servers) > 0 {
			srv = s.Servers[0]
		} else if s.Address != "" {
			srv = rawShadowsocksServer{
				Address:  s.Address,
				Port:     s.Port,
				Method:   s.Method,
				Password: s.Password,
				UoT:      s.UoT,
			}
		}
	}
	if srv.Address == "" || srv.Port <= 0 || srv.Port > 65535 || srv.Method == "" || srv.Password == "" {
		return nil, fmt.Errorf("shadowsocks outbound %q requires valid address, port, method, and password", out.Tag)
	}
	method := strings.ToLower(strings.TrimSpace(srv.Method))
	if strings.HasPrefix(method, "2022-blake3-") {
		return serial.ToTypedMessage(&shadowsocks_2022.ClientConfig{
			Address:    net.NewIPOrDomain(net.ParseAddress(srv.Address)),
			Port:       uint32(srv.Port),
			Method:     method,
			Key:        srv.Password,
			UdpOverTcp: srv.UoT,
		}), nil
	}

	cipher := ssCipherFromString(method)
	if cipher == shadowsocks.CipherType_UNKNOWN {
		return nil, fmt.Errorf("unsupported shadowsocks cipher %q", srv.Method)
	}
	return serial.ToTypedMessage(&shadowsocks.ClientConfig{
		Server: &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(net.ParseAddress(srv.Address)),
			Port:    uint32(srv.Port),
			User: &protocol.User{
				Account: serial.ToTypedMessage(&shadowsocks.Account{
					Password:   srv.Password,
					CipherType: cipher,
				}),
			},
		},
	}), nil
}

func ssCipherFromString(c string) shadowsocks.CipherType {
	switch strings.ToLower(c) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	case "none", "plain":
		return shadowsocks.CipherType_NONE
	default:
		return shadowsocks.CipherType_UNKNOWN
	}
}
