//go:build minimal && !with_shadowsocks_outbound

package xray

import (
	"fmt"

	"github.com/xtls/xray-core/common/serial"
)

const ShadowsocksOutboundBuildEnabled = false

func buildShadowsocksOutbound(out rawOutboundConfig) (*serial.TypedMessage, error) {
	return nil, fmt.Errorf("shadowsocks outbound is disabled in this build")
}
