package xray

import (
	"strings"

	"mini-xray-agent/core"

	// Mandatory and minimal Xray features only.
	// Deliberately excluded to keep binary size and RSS minimal:
	// - app/commander, app/log/command, app/proxyman/command, app/stats/command
	// - app/observatory, app/metrics, app/reverse, app/dns/fakedns
	// - proxy/vmess, proxy/trojan, proxy/wireguard, proxy/http, proxy/socks, proxy/dokodemo, proxy/loopback
	// - transport/internet/grpc, websocket, splithttp, kcp, httpupgrade
	// - main/toml, main/yaml, main/confloader, main/commands
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
)

// Driver implements core.Driver for Xray-core.
type Driver struct{}

var _ core.Driver = Driver{}

func NewDriver() core.Driver {
	return Driver{}
}

func (Driver) Name() string {
	return "xray"
}

func (Driver) Capabilities() core.BuildCapabilities {
	return CurrentBuildCapabilities()
}

func (Driver) MarshalConfig(ir core.ConfigIR) ([]byte, error) {
	return MarshalConfigIR(ir)
}

func (Driver) NewEngineFromFile(path string, tuning core.HY2Tuning, hook *core.TrafficHook) (core.Engine, error) {
	return NewEngineFromFile(path, tuning, hook)
}

func CurrentBuildCapabilities() core.BuildCapabilities {
	caps := core.BuildCapabilities{
		CoreType:            "xray",
		VLESSInbound:        VLESSBuildEnabled,
		Hysteria2Inbound:    Hysteria2BuildEnabled,
		ShadowsocksOutbound: ShadowsocksOutboundBuildEnabled,
		DirectOutbound:      true,
		UserRateLimit:       UserRateLimitBuildEnabled,
	}
	parts := make([]string, 0, 4)
	if caps.VLESSInbound {
		parts = append(parts, "vless")
	}
	if caps.Hysteria2Inbound {
		parts = append(parts, "hy2")
	}
	parts = append(parts, "direct")
	if caps.ShadowsocksOutbound {
		parts = append(parts, "ss")
	}
	caps.BuildID = strings.Join(parts, "-")
	return caps
}
