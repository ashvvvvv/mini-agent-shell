//go:build with_hysteria2 || !minimal

package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	proxyHysteria "github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	transportHysteria "github.com/xtls/xray-core/transport/internet/hysteria"
)

const Hysteria2BuildEnabled = true

type rawHysteriaInboundSettings struct {
	Version int32             `json:"version"`
	Clients []rawHysteriaUser `json:"clients"`
	Users   []rawHysteriaUser `json:"users"`
}

type rawHysteriaUser struct {
	Auth     string `json:"auth"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	Level    uint32 `json:"level"`
}

func buildHysteria2Inbound(in rawInboundConfig, tuning core.HY2Tuning) (*serial.TypedMessage, *internet.StreamConfig, error) {
	var settings rawHysteriaInboundSettings
	if len(in.Settings) > 0 {
		if err := json.Unmarshal(in.Settings, &settings); err != nil {
			return nil, nil, fmt.Errorf("parse hysteria2 settings: %w", err)
		}
	}
	if settings.Version != 0 && settings.Version != 2 {
		return nil, nil, fmt.Errorf("unsupported hysteria version %d", settings.Version)
	}
	clients := settings.Clients
	if len(clients) == 0 {
		clients = settings.Users
	}
	if len(clients) == 0 && len(in.Users) > 0 {
		for _, u := range in.Users {
			clients = append(clients, rawHysteriaUser{
				Auth:  firstNonEmpty(u.ID, u.UUID),
				Email: firstNonEmpty(u.Email, u.Name),
				Level: u.Level,
			})
		}
	}

	serverCfg := &proxyHysteria.ServerConfig{
		Users: make([]*protocol.User, 0, len(clients)),
	}
	for _, c := range clients {
		auth := firstNonEmpty(c.Auth, c.Password)
		if auth == "" {
			continue
		}
		email := firstNonEmpty(c.Email, c.Name, auth)
		serverCfg.Users = append(serverCfg.Users, &protocol.User{
			Email: email,
			Level: c.Level,
			Account: serial.ToTypedMessage(&account.Account{
				Auth: auth,
			}),
		})
	}

	streamCfg, err := buildHysteria2StreamConfig(in, tuning)
	if err != nil {
		return nil, nil, err
	}
	return serial.ToTypedMessage(serverCfg), streamCfg, nil
}

func buildHysteria2StreamConfig(in rawInboundConfig, tuning core.HY2Tuning) (*internet.StreamConfig, error) {
	stream := &internet.StreamConfig{
		ProtocolName: "hysteria",
		TransportSettings: []*internet.TransportConfig{
			{
				ProtocolName: "hysteria",
				Settings: serial.ToTypedMessage(&transportHysteria.Config{
					Version: 2,
				}),
			},
		},
	}

	// TLS configuration for QUIC / HTTP/3
	var tlsRaw *rawTLSConfig
	if in.StreamSettings != nil && in.StreamSettings.TLSSettings != nil {
		tlsRaw = in.StreamSettings.TLSSettings
	} else if in.TLS != nil {
		tlsRaw = &rawTLSConfig{
			ServerName: in.TLS.ServerName,
			ALPN:       []string{"h3"},
			Certificates: []rawTLSCertConfig{
				{
					CertificateFile: in.TLS.CertificatePath,
					KeyFile:         in.TLS.KeyPath,
				},
			},
		}
	}
	if tlsRaw == nil {
		return nil, fmt.Errorf("hysteria2 inbound %q requires tls configuration", in.Tag)
	}
	if len(tlsRaw.ALPN) == 0 {
		tlsRaw.ALPN = []string{"h3"}
	}
	tlsMsg, tlsType, err := buildTLSSecurity(tlsRaw)
	if err != nil {
		return nil, err
	}
	stream.SecurityType = tlsType
	stream.SecuritySettings = []*serial.TypedMessage{tlsMsg}

	// Salamander UDP obfuscation (either from Xray finalmask.udp or sing-box obfs)
	if in.StreamSettings != nil && in.StreamSettings.FinalMask != nil {
		for _, m := range in.StreamSettings.FinalMask.Udp {
			if strings.EqualFold(m.Type, "salamander") {
				var sal struct {
					Password string `json:"password"`
				}
				if len(m.Settings) > 0 {
					_ = json.Unmarshal(m.Settings, &sal)
				}
				if sal.Password == "" {
					return nil, fmt.Errorf("salamander mask requires password")
				}
				stream.Udpmasks = append(stream.Udpmasks, serial.ToTypedMessage(&salamander.Config{
					Password: sal.Password,
				}))
			}
		}
	} else if in.Obfs != nil && strings.EqualFold(in.Obfs.Type, "salamander") && in.Obfs.Password != "" {
		stream.Udpmasks = append(stream.Udpmasks, serial.ToTypedMessage(&salamander.Config{
			Password: in.Obfs.Password,
		}))
	}

	// QUIC / Brutal congestion parameters
	upMbps := in.UpMbps
	downMbps := in.DownMbps
	ignoreClientBW := in.IgnoreClientBandwidth
	brutalDebug := in.BrutalDebug
	var quicParams *internet.QuicParams

	if in.StreamSettings != nil && in.StreamSettings.FinalMask != nil && in.StreamSettings.FinalMask.QuicParams != nil {
		qp := in.StreamSettings.FinalMask.QuicParams
		upBps := parseBandwidthBps(qp.BrutalUp)
		downBps := parseBandwidthBps(qp.BrutalDown)
		quicParams = &internet.QuicParams{
			Congestion: strings.ToLower(qp.Congestion),
			BrutalUp:   upBps,
			BrutalDown: downBps,
		}
		if qp.Debug {
			brutalDebug = true
		}
	}

	if tuning.Enabled {
		if tuning.UpMbps > 0 {
			upMbps = tuning.UpMbps
		}
		if tuning.DownMbps > 0 {
			downMbps = tuning.DownMbps
		}
		if tuning.IgnoreClientBandwidth {
			ignoreClientBW = true
		}
		if tuning.BrutalDebug {
			brutalDebug = true
		}
	}

	if upMbps > 0 || downMbps > 0 || ignoreClientBW {
		if quicParams == nil {
			quicParams = &internet.QuicParams{}
		}
		if upMbps > 0 {
			quicParams.BrutalUp = uint64(upMbps) * 1000 * 1000 / 8
		}
		if downMbps > 0 {
			quicParams.BrutalDown = uint64(downMbps) * 1000 * 1000 / 8
		}
		if ignoreClientBW && quicParams.BrutalUp > 0 {
			quicParams.Congestion = "force-brutal"
		} else if quicParams.Congestion == "" && (quicParams.BrutalUp > 0 || quicParams.BrutalDown > 0) {
			quicParams.Congestion = "brutal"
		}
	}
	if brutalDebug {
		_ = os.Setenv("HYSTERIA_BBR_DEBUG", "true")
		_ = os.Setenv("HYSTERIA_BRUTAL_DEBUG", "true")
	}
	// Bound QUIC receive windows and stream concurrency by default so Hysteria2
	// does not pre-grant Xray's 8 MB/stream & 20 MB/conn windows on low-RAM nodes.
	// quic-go auto-tunes from Init -> Max when BDP requires it.
	if quicParams == nil {
		quicParams = &internet.QuicParams{}
	}
	if quicParams.InitStreamReceiveWindow == 0 {
		quicParams.InitStreamReceiveWindow = 512 * 1024 // 512 KB initial
	}
	if quicParams.MaxStreamReceiveWindow == 0 {
		quicParams.MaxStreamReceiveWindow = 2 * 1024 * 1024 // 2 MB max auto-tuned
	}
	if quicParams.InitConnReceiveWindow == 0 {
		quicParams.InitConnReceiveWindow = 1024 * 1024 // 1 MB initial
	}
	if quicParams.MaxConnReceiveWindow == 0 {
		quicParams.MaxConnReceiveWindow = 4 * 1024 * 1024 // 4 MB max auto-tuned
	}
	if quicParams.MaxIncomingStreams == 0 {
		quicParams.MaxIncomingStreams = 256
	}
	if quicParams.MaxIdleTimeout == 0 {
		quicParams.MaxIdleTimeout = 20
	}
	stream.QuicParams = quicParams

	return stream, nil
}

func parseBandwidthBps(s string) uint64 {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0
	}
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "mbps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "mbps"))
		mult = 1000 * 1000 / 8
	case strings.HasSuffix(s, "gbps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "gbps"))
		mult = 1000 * 1000 * 1000 / 8
	case strings.HasSuffix(s, "kbps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "kbps"))
		mult = 1000 / 8
	case strings.HasSuffix(s, "bps"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "bps"))
		mult = 1
	default:
		// Plain number in Xray QuicParams Bandwidth is treated as Mbps if small or bps
		mult = 1000 * 1000 / 8
	}
	var v uint64
	_, _ = fmt.Sscanf(s, "%d", &v)
	return v * mult
}

func applyHysteria2Users(ctx context.Context, rawProxy interface{}, tag string, users []panelapi.User, oldUsers map[int]panelapi.User) (bool, error) {
	srv, ok := rawProxy.(*proxyHysteria.Server)
	if !ok {
		return false, nil
	}
	removed, added := core.UserChanges(oldUsers, users)
	for _, old := range removed {
		if email := emailForUser(old); email != "" {
			_ = srv.RemoveUser(ctx, email)
		}
		if old.Password != "" {
			_ = srv.RemoveUser(ctx, old.Password)
		}
	}
	for _, u := range added {
		auth := firstNonEmpty(u.Password, u.UUID)
		if auth == "" {
			continue
		}
		email := emailForUser(u)
		if srv.GetUser(ctx, email) != nil {
			_ = srv.RemoveUser(ctx, email)
		}
		if auth != email && srv.GetUser(ctx, auth) != nil {
			_ = srv.RemoveUser(ctx, auth)
		}
		memUser := &protocol.MemoryUser{
			Email: email,
			Account: &account.MemoryAccount{
				Auth: auth,
			},
		}
		if err := srv.AddUser(ctx, memUser); err != nil {
			return true, fmt.Errorf("add hysteria2 user %s to %s: %w", email, tag, err)
		}
	}
	return true, nil
}
