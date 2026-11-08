//go:build minimal && !with_vless

package xray

import (
	"context"
	"fmt"

	"mini-xray-agent/panelapi"

	"github.com/xtls/xray-core/common/serial"
)

const VLESSBuildEnabled = false

type rawVLESSClient struct {
	ID    string `json:"id"`
	UUID  string `json:"uuid"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Flow  string `json:"flow"`
	Level uint32 `json:"level"`
}

func buildVLESSProxySettings(in rawInboundConfig) (*serial.TypedMessage, string, error) {
	return nil, "", fmt.Errorf("vless inbound is disabled in this build")
}

func buildRealitySecurity(r *rawRealityConfig) (*serial.TypedMessage, string, error) {
	return nil, "", fmt.Errorf("reality security is disabled in this build")
}

func applyVLESSUsers(ctx context.Context, rawProxy interface{}, tag, defaultFlow string, users []panelapi.User, oldUsers map[int]panelapi.User) (bool, error) {
	return false, nil
}
