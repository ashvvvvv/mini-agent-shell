package xray

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	 xrayLog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	comLog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type rawRootConfig struct {
	Log       *rawLogConfig       `json:"log"`
	Inbounds  []rawInboundConfig  `json:"inbounds"`
	Outbounds []rawOutboundConfig `json:"outbounds"`
	Routing   *rawRoutingConfig   `json:"routing"`
	Route     *rawRoutingConfig   `json:"route"`
}

type rawLogConfig struct {
	LogLevel string `json:"loglevel"`
	Level    string `json:"level"`
}

type rawInboundConfig struct {
	Tag            string             `json:"tag"`
	Protocol       string             `json:"protocol"`
	Type           string             `json:"type"`
	Listen         string             `json:"listen"`
	Port           int                `json:"port"`
	ListenPort     int                `json:"listen_port"`
	Decryption     string             `json:"decryption"`
	Settings       json.RawMessage    `json:"settings"`
	StreamSettings *rawStreamSettings `json:"streamSettings"`
	Sniffing       *rawSniffingConfig `json:"sniffing"`

	// Compatibility fields for sing-box / mini-sb-agent style inbound JSON
	Users                 []rawVLESSClient `json:"users"`
	TLS                   *rawSingTLS      `json:"tls"`
	UpMbps                int              `json:"up_mbps"`
	DownMbps              int              `json:"down_mbps"`
	IgnoreClientBandwidth bool             `json:"ignore_client_bandwidth"`
	BrutalDebug           bool             `json:"brutal_debug"`
	Obfs                  *rawSingObfs     `json:"obfs"`
}

type rawSniffingConfig struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
	RouteOnly    bool     `json:"routeOnly"`
}

type rawStreamSettings struct {
	Network          string            `json:"network"`
	Security         string            `json:"security"`
	TLSSettings      *rawTLSConfig     `json:"tlsSettings"`
	REALITYSettings  *rawRealityConfig `json:"realitySettings"`
	TCPSettings      *rawTCPSettings   `json:"tcpSettings"`
	HysteriaSettings json.RawMessage   `json:"hysteriaSettings"`
	FinalMask        *rawFinalMask     `json:"finalmask"`
}

type rawTCPSettings struct {
	AcceptProxyProtocol bool `json:"acceptProxyProtocol"`
}

type rawTLSConfig struct {
	ServerName   string             `json:"serverName"`
	ALPN         []string           `json:"alpn"`
	Certificates []rawTLSCertConfig `json:"certificates"`
}

type rawTLSCertConfig struct {
	CertificateFile string   `json:"certificateFile"`
	KeyFile         string   `json:"keyFile"`
	Certificate     []string `json:"certificate"`
	Key             []string `json:"key"`
}

type rawRealityConfig struct {
	Show        bool                 `json:"show"`
	Dest        string               `json:"dest"`
	Target      string               `json:"target"`
	Type        string               `json:"type"`
	Xver        uint64               `json:"xver"`
	ServerNames []string             `json:"serverNames"`
	ServerName  string               `json:"server_name"`
	PrivateKey  string               `json:"privateKey"`
	PrivateKey2 string               `json:"private_key"`
	ShortIds    []string             `json:"shortIds"`
	ShortID     []string             `json:"short_id"`
	Mldsa65Seed string               `json:"mldsa65Seed"`
	MaxTimeDiff uint64               `json:"maxTimeDiff"`
	Handshake   *rawRealityHandshake `json:"handshake"`
}

type rawRealityHandshake struct {
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
}

type rawFinalMask struct {
	Udp        []rawMask      `json:"udp"`
	QuicParams *rawQuicParams `json:"quicParams"`
}

type rawMask struct {
	Type     string          `json:"type"`
	Settings json.RawMessage `json:"settings"`
}

type rawQuicParams struct {
	Congestion string `json:"congestion"`
	Debug      bool   `json:"debug"`
	BrutalUp   string `json:"brutalUp"`
	BrutalDown string `json:"brutalDown"`
}

type rawSingTLS struct {
	Enabled         bool            `json:"enabled"`
	ServerName      string          `json:"server_name"`
	CertificatePath string          `json:"certificate_path"`
	KeyPath         string          `json:"key_path"`
	Reality         *rawSingReality `json:"reality"`
}

type rawSingReality struct {
	Enabled     bool                 `json:"enabled"`
	Handshake   *rawRealityHandshake `json:"handshake"`
	PrivateKey  string               `json:"private_key"`
	ShortID     []string             `json:"short_id"`
	Mldsa65Seed string               `json:"mldsa65Seed"`
}

type rawSingObfs struct {
	Type     string `json:"type"`
	Password string `json:"password"`
}

type rawOutboundConfig struct {
	Tag      string          `json:"tag"`
	Protocol string          `json:"protocol"`
	Type     string          `json:"type"`
	Settings json.RawMessage `json:"settings"`

	// Compatibility fields for sing-box / mini-sb-agent style outbound JSON
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Method     string `json:"method"`
	Password   string `json:"password"`
}

type rawRoutingConfig struct {
	DomainStrategy string           `json:"domainStrategy"`
	Rules          []rawRoutingRule `json:"rules"`
	Final          string           `json:"final"`
}

type rawRoutingRule struct {
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag"`
	Inbound     []string `json:"inbound"`
	OutboundTag string   `json:"outboundTag"`
	Outbound    string   `json:"outbound"`
}

type BuiltConfig struct {
	AppConfigs         []*serial.TypedMessage
	InboundConfigs     []*xrayCore.InboundHandlerConfig
	OutboundConfigs    []*xrayCore.OutboundHandlerConfig
	InboundTags        []string
	InboundDefaultFlow map[string]string
}

func LoadConfigFile(path string, tuning core.HY2Tuning) (*BuiltConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadConfigBytes(data, tuning)
}

func LoadConfigBytes(data []byte, tuning core.HY2Tuning) (*BuiltConfig, error) {
	var raw rawRootConfig
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode config json: %w", err)
	}

	logSeverity := comLog.Severity_Warning
	if raw.Log != nil {
		lvl := strings.ToLower(firstNonEmpty(raw.Log.LogLevel, raw.Log.Level))
		switch lvl {
		case "debug":
			logSeverity = comLog.Severity_Debug
		case "info":
			logSeverity = comLog.Severity_Info
		case "warn", "warning", "":
			logSeverity = comLog.Severity_Warning
		case "error":
			logSeverity = comLog.Severity_Error
		case "none":
			logSeverity = comLog.Severity_Unknown
		}
	}

	apps := []*serial.TypedMessage{
		serial.ToTypedMessage(&xrayLog.Config{
			ErrorLogType:  xrayLog.LogType_Console,
			ErrorLogLevel: logSeverity,
			AccessLogType: xrayLog.LogType_None,
		}),
		serial.ToTypedMessage(&policy.Config{
			Level: map[uint32]*policy.Policy{
				0: {
					Timeout: &policy.Policy_Timeout{
						Handshake:      &policy.Second{Value: 4},
						ConnectionIdle: &policy.Second{Value: 120},
						UplinkOnly:     &policy.Second{Value: 1},
						DownlinkOnly:   &policy.Second{Value: 1},
					},
					Buffer: &policy.Policy_Buffer{
						Connection: defaultPipeBufferLimit,
					},
				},
			},
		}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}

	built := &BuiltConfig{
		AppConfigs:         apps,
		InboundDefaultFlow: make(map[string]string, len(raw.Inbounds)),
	}

	for i, in := range raw.Inbounds {
		protoName := strings.ToLower(strings.TrimSpace(firstNonEmpty(in.Protocol, in.Type)))
		port := in.Port
		if port <= 0 {
			port = in.ListenPort
		}
		if port <= 0 || port > 65535 {
			return nil, fmt.Errorf("inbounds[%d] (%s): invalid port %d", i, in.Tag, port)
		}
		listenAddr := in.Listen
		if listenAddr == "" || listenAddr == "::" {
			listenAddr = "0.0.0.0"
		}
		tag := in.Tag
		if tag == "" {
			tag = fmt.Sprintf("%s-%d-in", protoName, i)
		}

		receiver := &proxyman.ReceiverConfig{
			PortList: &net.PortList{
				Range: []*net.PortRange{
					{From: uint32(port), To: uint32(port)},
				},
			},
			Listen: net.NewIPOrDomain(net.ParseAddress(listenAddr)),
		}
		if in.Sniffing != nil && in.Sniffing.Enabled {
			destOverride := in.Sniffing.DestOverride
			if len(destOverride) == 0 {
				destOverride = []string{"http", "tls"}
			}
			receiver.SniffingSettings = &proxyman.SniffingConfig{
				Enabled:             true,
				DestinationOverride: destOverride,
				RouteOnly:           in.Sniffing.RouteOnly,
			}
		}

		var proxySettings *serial.TypedMessage
		var streamCfg *internet.StreamConfig
		var defaultFlow string
		var err error

		switch protoName {
		case "vless":
			proxySettings, defaultFlow, err = buildVLESSProxySettings(in)
			if err != nil {
				return nil, fmt.Errorf("inbounds[%d] (%s): %w", i, tag, err)
			}
			streamCfg, err = buildTCPOrRealityStreamConfig(in)
			if err != nil {
				return nil, fmt.Errorf("inbounds[%d] (%s) streamSettings: %w", i, tag, err)
			}
		case "hysteria", "hysteria2", "hy2":
			proxySettings, streamCfg, err = buildHysteria2Inbound(in, tuning)
			if err != nil {
				return nil, fmt.Errorf("inbounds[%d] (%s): %w", i, tag, err)
			}
		default:
			return nil, fmt.Errorf("inbounds[%d] (%s): unsupported inbound protocol %q", i, tag, protoName)
		}

		receiver.StreamSettings = streamCfg
		built.InboundConfigs = append(built.InboundConfigs, &xrayCore.InboundHandlerConfig{
			Tag:              tag,
			ReceiverSettings: serial.ToTypedMessage(receiver),
			ProxySettings:    proxySettings,
		})
		built.InboundTags = append(built.InboundTags, tag)
		built.InboundDefaultFlow[tag] = defaultFlow
	}

	outbounds := raw.Outbounds
	if len(outbounds) == 0 {
		outbounds = []rawOutboundConfig{
			{Tag: "direct", Protocol: "freedom"},
			{Tag: "block", Protocol: "blackhole"},
		}
	}

	var builtOutbounds []*xrayCore.OutboundHandlerConfig
	for i, out := range outbounds {
		protoName := strings.ToLower(strings.TrimSpace(firstNonEmpty(out.Protocol, out.Type)))
		if protoName == "dns" {
			// Skip legacy sing-box dns-out pseudo-outbound.
			continue
		}
		tag := out.Tag
		if tag == "" {
			tag = fmt.Sprintf("%s-%d-out", protoName, i)
		}
		var proxySettings *serial.TypedMessage
		var err error
		switch protoName {
		case "freedom", "direct":
			proxySettings = serial.ToTypedMessage(&freedom.Config{})
		case "blackhole", "block":
			proxySettings = serial.ToTypedMessage(&blackhole.Config{})
		case "shadowsocks", "ss":
			proxySettings, err = buildShadowsocksOutbound(out)
			if err != nil {
				return nil, fmt.Errorf("outbounds[%d] (%s): %w", i, tag, err)
			}
		default:
			return nil, fmt.Errorf("outbounds[%d] (%s): unsupported outbound protocol %q", i, tag, protoName)
		}

		builtOutbounds = append(builtOutbounds, &xrayCore.OutboundHandlerConfig{
			Tag:            tag,
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{}),
			ProxySettings:  proxySettings,
		})
	}

	routingCfg := raw.Routing
	if routingCfg == nil {
		routingCfg = raw.Route
	}
	if routingCfg != nil {
		// In Xray, the first outbound in OutboundConfigs is the default (final) outbound.
		if routingCfg.Final != "" {
			builtOutbounds = reorderDefaultOutbound(builtOutbounds, routingCfg.Final)
		}
		if len(routingCfg.Rules) > 0 {
			var rules []*router.RoutingRule
			for _, r := range routingCfg.Rules {
				inTags := r.InboundTag
				if len(inTags) == 0 {
					inTags = r.Inbound
				}
				outTag := firstNonEmpty(r.OutboundTag, r.Outbound)
				if len(inTags) == 0 || outTag == "" {
					continue
				}
				rules = append(rules, &router.RoutingRule{
					InboundTag: inTags,
					TargetTag: &router.RoutingRule_Tag{
						Tag: outTag,
					},
				})
			}
			if len(rules) > 0 {
				built.AppConfigs = append(built.AppConfigs, serial.ToTypedMessage(&router.Config{
					DomainStrategy: router.Config_AsIs,
					Rule:           rules,
				}))
			}
		}
	}

	built.OutboundConfigs = builtOutbounds
	return built, nil
}

func reorderDefaultOutbound(outbounds []*xrayCore.OutboundHandlerConfig, finalTag string) []*xrayCore.OutboundHandlerConfig {
	idx := -1
	for i, o := range outbounds {
		if o.Tag == finalTag {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return outbounds
	}
	out := make([]*xrayCore.OutboundHandlerConfig, 0, len(outbounds))
	out = append(out, outbounds[idx])
	out = append(out, outbounds[:idx]...)
	out = append(out, outbounds[idx+1:]...)
	return out
}

func buildTCPOrRealityStreamConfig(in rawInboundConfig) (*internet.StreamConfig, error) {
	stream := &internet.StreamConfig{
		ProtocolName: "tcp",
		TransportSettings: []*internet.TransportConfig{
			{
				ProtocolName: "tcp",
				Settings:     serial.ToTypedMessage(&tcp.Config{}),
			},
		},
	}

	if in.StreamSettings != nil {
		if in.StreamSettings.TCPSettings != nil && in.StreamSettings.TCPSettings.AcceptProxyProtocol {
			stream.TransportSettings[0].Settings = serial.ToTypedMessage(&tcp.Config{
				AcceptProxyProtocol: true,
			})
		}
		switch strings.ToLower(strings.TrimSpace(in.StreamSettings.Security)) {
		case "", "none":
			return stream, nil
		case "reality":
			tm, secType, err := buildRealitySecurity(in.StreamSettings.REALITYSettings)
			if err != nil {
				return nil, err
			}
			stream.SecurityType = secType
			stream.SecuritySettings = []*serial.TypedMessage{tm}
			return stream, nil
		case "tls":
			tm, secType, err := buildTLSSecurity(in.StreamSettings.TLSSettings)
			if err != nil {
				return nil, err
			}
			stream.SecurityType = secType
			stream.SecuritySettings = []*serial.TypedMessage{tm}
			return stream, nil
		default:
			return nil, fmt.Errorf("unsupported stream security %q", in.StreamSettings.Security)
		}
	}

	// Compatibility path: sing-box style `tls` block
	if in.TLS != nil && in.TLS.Enabled {
		if in.TLS.Reality != nil && in.TLS.Reality.Enabled {
			r := &rawRealityConfig{
				ServerName:  in.TLS.ServerName,
				PrivateKey:  in.TLS.Reality.PrivateKey,
				ShortID:     in.TLS.Reality.ShortID,
				Mldsa65Seed: in.TLS.Reality.Mldsa65Seed,
				Handshake:   in.TLS.Reality.Handshake,
			}
			tm, secType, err := buildRealitySecurity(r)
			if err != nil {
				return nil, err
			}
			stream.SecurityType = secType
			stream.SecuritySettings = []*serial.TypedMessage{tm}
			return stream, nil
		}
		tm, secType, err := buildTLSSecurity(&rawTLSConfig{
			ServerName: in.TLS.ServerName,
			Certificates: []rawTLSCertConfig{
				{
					CertificateFile: in.TLS.CertificatePath,
					KeyFile:         in.TLS.KeyPath,
				},
			},
		})
		if err != nil {
			return nil, err
		}
		stream.SecurityType = secType
		stream.SecuritySettings = []*serial.TypedMessage{tm}
	}

	return stream, nil
}

func buildTLSSecurity(t *rawTLSConfig) (*serial.TypedMessage, string, error) {
	if t == nil {
		return nil, "", fmt.Errorf("missing tls settings")
	}
	cfg := &tls.Config{
		ServerName:   t.ServerName,
		NextProtocol: t.ALPN,
	}
	for _, c := range t.Certificates {
		cert := &tls.Certificate{
			Usage: tls.Certificate_ENCIPHERMENT,
		}
		if c.CertificateFile != "" {
			data, err := os.ReadFile(c.CertificateFile)
			if err != nil {
				return nil, "", fmt.Errorf("read certificate %q: %w", c.CertificateFile, err)
			}
			cert.Certificate = data
			cert.CertificatePath = c.CertificateFile
		} else if len(c.Certificate) > 0 {
			cert.Certificate = []byte(strings.Join(c.Certificate, "\n"))
			cert.OneTimeLoading = true
		}
		if c.KeyFile != "" {
			data, err := os.ReadFile(c.KeyFile)
			if err != nil {
				return nil, "", fmt.Errorf("read private key %q: %w", c.KeyFile, err)
			}
			cert.Key = data
			cert.KeyPath = c.KeyFile
		} else if len(c.Key) > 0 {
			cert.Key = []byte(strings.Join(c.Key, "\n"))
			cert.OneTimeLoading = true
		}
		if len(cert.Certificate) == 0 || len(cert.Key) == 0 {
			return nil, "", fmt.Errorf("tls certificate or private key is empty")
		}
		cfg.Certificate = append(cfg.Certificate, cert)
	}
	tm := serial.ToTypedMessage(cfg)
	return tm, tm.Type, nil
}

func emailForUser(u panelapi.User) string {
	if u.Name != "" {
		return u.Name
	}
	if u.ID > 0 {
		return strconv.Itoa(u.ID)
	}
	return firstNonEmpty(u.UUID, u.Password)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
