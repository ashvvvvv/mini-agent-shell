//go:build with_vless || !minimal

package xray

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	vlessInbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
)

const VLESSBuildEnabled = true

type rawVLESSInboundSettings struct {
	Clients    []rawVLESSClient `json:"clients"`
	Decryption string           `json:"decryption"`
	Flow       string           `json:"flow"`
}

type rawVLESSClient struct {
	ID    string `json:"id"`
	UUID  string `json:"uuid"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Flow  string `json:"flow"`
	Level uint32 `json:"level"`
}

func buildVLESSProxySettings(in rawInboundConfig) (*serial.TypedMessage, string, error) {
	var settings rawVLESSInboundSettings
	if len(in.Settings) > 0 {
		if err := json.Unmarshal(in.Settings, &settings); err != nil {
			return nil, "", fmt.Errorf("parse vless settings: %w", err)
		}
	}
	if len(settings.Clients) == 0 && len(in.Users) > 0 {
		settings.Clients = in.Users
	}
	if settings.Decryption == "" {
		if in.Decryption != "" {
			settings.Decryption = in.Decryption
		} else {
			settings.Decryption = "none"
		}
	}

	defaultFlow := settings.Flow
	if defaultFlow == "" {
		// Default to xtls-rprx-vision for Reality TCP when decryption is "none",
		// matching Xboard + mini-sb-agent behavior.
		isReality := (in.StreamSettings != nil && strings.EqualFold(in.StreamSettings.Security, "reality")) ||
			(in.TLS != nil && in.TLS.Reality != nil && in.TLS.Reality.Enabled)
		if isReality && settings.Decryption == "none" {
			defaultFlow = vless.XRV
		}
	}

	cfg := &vlessInbound.Config{
		Clients:    make([]*protocol.User, 0, len(settings.Clients)),
		Decryption: settings.Decryption,
	}

	if err := applyVLESSDecryptionConfig(cfg, settings.Decryption); err != nil {
		return nil, "", err
	}

	for _, c := range settings.Clients {
		idStr := firstNonEmpty(c.ID, c.UUID)
		if idStr == "" {
			continue
		}
		u, err := uuid.ParseString(idStr)
		if err != nil {
			return nil, "", fmt.Errorf("invalid vless client uuid %q: %w", idStr, err)
		}
		flow := c.Flow
		if flow == "" {
			flow = defaultFlow
		}
		email := firstNonEmpty(c.Email, c.Name, u.String())
		cfg.Clients = append(cfg.Clients, &protocol.User{
			Email: email,
			Level: c.Level,
			Account: serial.ToTypedMessage(&vless.Account{
				Id:   u.String(),
				Flow: flow,
			}),
		})
	}

	return serial.ToTypedMessage(cfg), defaultFlow, nil
}

// applyVLESSDecryptionConfig parses Xray's native VLESS Encryption format:
// "none" or "mlkem768x25519plus.<native|xorpub|random>.<ticket>[.<padding>].<privateKey>"
func applyVLESSDecryptionConfig(cfg *vlessInbound.Config, rawDecryption string) error {
	if rawDecryption == "" || rawDecryption == "none" {
		cfg.Decryption = "none"
		return nil
	}
	s := strings.Split(rawDecryption, ".")
	if len(s) < 4 || s[0] != "mlkem768x25519plus" {
		return fmt.Errorf("unsupported vless decryption %q", rawDecryption)
	}
	switch s[1] {
	case "native":
		cfg.XorMode = 0
	case "xorpub":
		cfg.XorMode = 1
	case "random":
		cfg.XorMode = 2
	default:
		return fmt.Errorf("unsupported vless decryption mode %q", s[1])
	}
	t := strings.SplitN(strings.TrimSuffix(s[2], "s"), "-", 2)
	fromSec, err := strconv.Atoi(t[0])
	if err != nil {
		return fmt.Errorf("invalid vless decryption ticket %q: %w", s[2], err)
	}
	cfg.SecondsFrom = int64(fromSec)
	if len(t) == 2 {
		toSec, err := strconv.Atoi(t[1])
		if err != nil {
			return fmt.Errorf("invalid vless decryption ticket range %q: %w", s[2], err)
		}
		cfg.SecondsTo = int64(toSec)
	}
	padding := 0
	for _, r := range s[3:] {
		if len(r) < 20 {
			padding += len(r) + 1
			continue
		}
		if b, _ := base64.RawURLEncoding.DecodeString(r); len(b) != 32 && len(b) != 64 {
			return fmt.Errorf("invalid vless decryption key segment %q", r)
		}
	}
	prefixLen := len("mlkem768x25519plus.") + len(s[1]) + 1 + len(s[2]) + 1
	if prefixLen > len(rawDecryption) {
		return fmt.Errorf("malformed vless decryption %q", rawDecryption)
	}
	rem := rawDecryption[prefixLen:]
	if padding > 0 {
		cfg.Padding = rem[:padding-1]
		rem = rem[padding:]
	}
	cfg.Decryption = rem
	return nil
}

func buildRealitySecurity(r *rawRealityConfig) (*serial.TypedMessage, string, error) {
	if r == nil {
		return nil, "", fmt.Errorf("missing reality settings")
	}
	dest := strings.TrimSpace(r.Dest)
	if dest == "" && r.Target != "" {
		dest = strings.TrimSpace(r.Target)
	}
	if dest == "" && r.Handshake != nil && r.Handshake.Server != "" {
		port := r.Handshake.ServerPort
		if port <= 0 {
			port = 443
		}
		dest = net.JoinHostPort(r.Handshake.Server, strconv.Itoa(port))
	}
	if dest == "" {
		return nil, "", fmt.Errorf("reality dest is empty")
	}
	if _, err := strconv.Atoi(dest); err == nil {
		dest = "localhost:" + dest
	}
	netType := r.Type
	if netType == "" {
		netType = "tcp"
	}
	serverNames := r.ServerNames
	if len(serverNames) == 0 && r.ServerName != "" {
		serverNames = []string{r.ServerName}
	}
	if len(serverNames) == 0 && r.Handshake != nil && r.Handshake.Server != "" {
		serverNames = []string{r.Handshake.Server}
	}
	if len(serverNames) == 0 {
		return nil, "", fmt.Errorf("reality serverNames is empty")
	}
	privBytes, err := decodeBase64Key(r.PrivateKey, 32)
	if err != nil {
		return nil, "", fmt.Errorf("invalid reality privateKey: %w", err)
	}

	rawShortIDs := r.ShortIds
	if len(rawShortIDs) == 0 && len(r.ShortID) > 0 {
		rawShortIDs = r.ShortID
	}
	if len(rawShortIDs) == 0 {
		rawShortIDs = []string{""}
	}
	shortIDs := make([][]byte, len(rawShortIDs))
	for i, s := range rawShortIDs {
		s = strings.TrimSpace(s)
		if len(s) > 16 {
			return nil, "", fmt.Errorf("reality shortId %q too long", s)
		}
		if len(s)%2 == 1 {
			s = "0" + s
		}
		buf := make([]byte, 8)
		if _, err := hex.Decode(buf, []byte(s)); err != nil {
			return nil, "", fmt.Errorf("invalid reality shortId %q: %w", s, err)
		}
		shortIDs[i] = buf
	}

	cfg := &reality.Config{
		Show:                  r.Show,
		Dest:                  dest,
		Type:                  netType,
		Xver:                  r.Xver,
		ServerNames:           serverNames,
		PrivateKey:            privBytes,
		MaxTimeDiff:           r.MaxTimeDiff,
		ShortIds:              shortIDs,
		LimitFallbackUpload:   &reality.LimitFallback{},
		LimitFallbackDownload: &reality.LimitFallback{},
	}
	if r.Mldsa65Seed != "" {
		if r.Mldsa65Seed == r.PrivateKey {
			return nil, "", fmt.Errorf("reality mldsa65Seed and privateKey cannot be identical")
		}
		seedBytes, err := decodeBase64Key(r.Mldsa65Seed, 32)
		if err != nil {
			return nil, "", fmt.Errorf("invalid reality mldsa65Seed: %w", err)
		}
		cfg.Mldsa65Seed = seedBytes
	}
	tm := serial.ToTypedMessage(cfg)
	return tm, tm.Type, nil
}

func decodeBase64Key(s string, expectedLen int) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == expectedLen {
			return b, nil
		}
	}
	return nil, fmt.Errorf("expected %d-byte base64 key, got %q", expectedLen, s)
}

func applyVLESSUsers(ctx context.Context, rawProxy interface{}, tag, defaultFlow string, users []panelapi.User, oldUsers map[int]panelapi.User) (bool, error) {
	h, ok := rawProxy.(*vlessInbound.Handler)
	if !ok {
		return false, nil
	}
	removed, added := core.UserChanges(oldUsers, users)
	for _, old := range removed {
		if email := emailForUser(old); email != "" {
			_ = h.RemoveUser(ctx, email)
		}
		if old.UUID != "" {
			_ = h.RemoveUser(ctx, old.UUID)
		}
	}
	for _, u := range added {
		if u.UUID == "" {
			continue
		}
		parsedID, err := uuid.ParseString(u.UUID)
		if err != nil {
			return true, fmt.Errorf("parse vless uuid for user %d on %s: %w", u.ID, tag, err)
		}
		email := emailForUser(u)
		if h.GetUser(ctx, email) != nil {
			_ = h.RemoveUser(ctx, email)
		}
		if u.UUID != email && h.GetUser(ctx, u.UUID) != nil {
			_ = h.RemoveUser(ctx, u.UUID)
		}
		memUser := &protocol.MemoryUser{
			Email: email,
			Account: &vless.MemoryAccount{
				ID:   protocol.NewID(parsedID),
				Flow: defaultFlow,
			},
		}
		if err := h.AddUser(ctx, memUser); err != nil {
			return true, fmt.Errorf("add vless user %s to %s: %w", email, tag, err)
		}
	}
	return true, nil
}

var _ = (*internet.StreamConfig)(nil)
