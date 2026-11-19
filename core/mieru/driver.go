package mieru

import (
	"strings"

	"mini-xray-agent/core"
)

// Driver implements core.Driver backed by github.com/enfein/mieru/v3 directly
// (no gRPC appctl server, no net/http, no xray-core).
type Driver struct{}

var _ core.Driver = Driver{}

func NewDriver() core.Driver {
	return Driver{}
}

func (Driver) Name() string {
	return "mieru"
}

func (Driver) Capabilities() core.BuildCapabilities {
	return CurrentBuildCapabilities()
}

func (Driver) MarshalConfig(ir core.ConfigIR) ([]byte, error) {
	return MarshalConfigIR(ir)
}

func (Driver) NewEngineFromFile(path string, _ core.HY2Tuning, hook *core.TrafficHook) (core.Engine, error) {
	return NewEngineFromFile(path, hook)
}

func CurrentBuildCapabilities() core.BuildCapabilities {
	caps := core.BuildCapabilities{
		CoreType:            "mieru",
		MieruInbound:        true,
		ShadowsocksOutbound: ShadowsocksOutboundBuildEnabled,
		DirectOutbound:      true,
		UserRateLimit:       UserRateLimitBuildEnabled,
	}
	parts := []string{"mieru", "direct"}
	if caps.ShadowsocksOutbound {
		parts = append(parts, "ss")
	}
	caps.BuildID = strings.Join(parts, "-")
	return caps
}
