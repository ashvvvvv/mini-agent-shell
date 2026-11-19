//go:build minimal && !with_shadowsocks_outbound

package mieru

import "fmt"

const ShadowsocksOutboundBuildEnabled = false

func newShadowsocksOutbound(spec outboundSpec) (outboundDialer, error) {
	return nil, fmt.Errorf("shadowsocks outbound %q is disabled in this build (rebuild with -tags with_shadowsocks_outbound)", spec.Tag)
}
