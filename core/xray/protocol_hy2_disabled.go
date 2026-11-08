//go:build minimal && !with_hysteria2

package xray

import (
	"context"
	"fmt"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
)

const Hysteria2BuildEnabled = false

func buildHysteria2Inbound(in rawInboundConfig, tuning core.HY2Tuning) (*serial.TypedMessage, *internet.StreamConfig, error) {
	return nil, nil, fmt.Errorf("hysteria2 inbound is disabled in this build")
}

func applyHysteria2Users(ctx context.Context, rawProxy interface{}, tag string, users []panelapi.User, oldUsers map[int]panelapi.User) (bool, error) {
	return false, nil
}
