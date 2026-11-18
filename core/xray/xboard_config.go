package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"
)

type XboardGenerateOptions = core.XboardGenerateOptions

func NormalizeNodeMode(v string) string {
	return core.NormalizeNodeMode(v)
}

func EnsureSelfSignedCert(certPath, keyPath, serverName string) error {
	return core.EnsureSelfSignedCert(certPath, keyPath, serverName)
}

func ValidateNodeProtocol(node panelapi.NodeSpec, cfg panelapi.NodeConfig) error {
	return core.ValidateNodeProtocol(node, cfg)
}

func GenerateXboardConfig(ctx context.Context, opts XboardGenerateOptions) (string, error) {
	return core.GenerateXboardConfig(ctx, NewDriver(), opts)
}

func GenerateTopologyConfig(ctx context.Context, panelURL, panelToken string, topology panelapi.Topology, out, certPath, keyPath string) error {
	return core.GenerateTopologyConfig(ctx, NewDriver(), panelURL, panelToken, topology, out, certPath, keyPath)
}

func BuildXrayConfigFromNode(cfg panelapi.NodeConfig, opts XboardGenerateOptions) ([]byte, error) {
	ir, err := core.BuildSingleNodeIR(cfg, opts)
	if err != nil {
		return nil, err
	}
	return MarshalConfigIR(ir)
}

// MarshalConfigIR translates a core-agnostic ConfigIR into Xray-core JSON
// matching the parser schema in core/xray/config.go.
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	logLevel := firstNonEmpty(ir.LogLevel, "warning")

	inbounds := make([]any, 0, len(ir.Inbounds))
	for _, in := range ir.Inbounds {
		rendered, err := marshalInboundIR(in)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, rendered)
	}

	outbounds := make([]any, 0, len(ir.Outbounds))
	if len(ir.Outbounds) == 0 {
		outbounds = append(outbounds,
			map[string]any{"protocol": "freedom", "tag": "direct"},
			map[string]any{"protocol": "blackhole", "tag": "block"},
		)
	} else {
		for _, out := range ir.Outbounds {
			rendered, err := marshalOutboundIR(out)
			if err != nil {
				return nil, err
			}
			outbounds = append(outbounds, rendered)
		}
	}

	routing := map[string]any{
		"domainStrategy": "AsIs",
		"final":          firstNonEmpty(ir.FinalOutbound, "direct"),
	}
	if len(ir.Routes) > 0 {
		rules := make([]any, 0, len(ir.Routes))
		for _, r := range ir.Routes {
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  []string{r.InboundTag},
				"outboundTag": r.OutboundTag,
			})
		}
		routing["rules"] = rules
	}

	root := map[string]any{
		"log":       map[string]any{"loglevel": logLevel},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routing,
	}
	return json.MarshalIndent(root, "", "  ")
}

func marshalInboundIR(in core.InboundIR) (map[string]any, error) {
	switch strings.ToLower(strings.TrimSpace(in.Protocol)) {
	case "vless":
		return marshalVLESSInboundIR(in)
	case "hysteria", "hysteria2":
		return marshalHY2InboundIR(in)
	default:
		return nil, fmt.Errorf("unsupported inbound protocol %q", in.Protocol)
	}
}

func marshalVLESSInboundIR(in core.InboundIR) (map[string]any, error) {
	if in.Reality == nil {
		return nil, fmt.Errorf("vless inbound %q missing reality config", in.Tag)
	}
	dest := in.Reality.Dest
	if dest == "" && in.Reality.HandshakeHost != "" {
		hp := in.Reality.HandshakePort
		if hp <= 0 {
			hp = 443
		}
		dest = net.JoinHostPort(in.Reality.HandshakeHost, strconv.Itoa(hp))
	}
	serverNames := in.Reality.ServerNames
	if len(serverNames) == 0 && in.Reality.ServerName != "" {
		serverNames = []string{in.Reality.ServerName}
	}
	shortIDs := in.Reality.ShortIDs
	if len(shortIDs) == 0 {
		shortIDs = []string{""}
	}
	realitySettings := map[string]any{
		"show":        false,
		"dest":        dest,
		"xver":        in.Reality.Xver,
		"serverNames": serverNames,
		"privateKey":  in.Reality.PrivateKey,
		"shortIds":    shortIDs,
	}
	if in.Reality.Mldsa65Seed != "" {
		realitySettings["mldsa65Seed"] = in.Reality.Mldsa65Seed
	}

	decryption := firstNonEmpty(in.Decryption, "none")
	settings := map[string]any{
		"clients":    []any{},
		"decryption": decryption,
	}
	if in.Flow != "" {
		settings["flow"] = in.Flow
	}

	return map[string]any{
		"tag":      firstNonEmpty(in.Tag, "vless-in"),
		"protocol": "vless",
		"listen":   core.DefaultListen(in.Listen),
		"port":     in.Port,
		"settings": settings,
		"streamSettings": map[string]any{
			"network":         "tcp",
			"security":        "reality",
			"realitySettings": realitySettings,
		},
	}, nil
}

func marshalHY2InboundIR(in core.InboundIR) (map[string]any, error) {
	if in.TLS == nil {
		return nil, fmt.Errorf("hysteria2 inbound %q missing tls config", in.Tag)
	}
	alpn := in.TLS.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	streamSettings := map[string]any{
		"network":  "hysteria",
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName": in.TLS.ServerName,
			"alpn":       alpn,
			"certificates": []any{
				map[string]any{
					"certificateFile": in.TLS.CertPath,
					"keyFile":         in.TLS.KeyPath,
				},
			},
		},
		"hysteriaSettings": map[string]any{
			"version": 2,
		},
	}

	var finalmask map[string]any
	if in.ObfsType != "" && in.ObfsPassword != "" {
		finalmask = map[string]any{
			"udp": []any{
				map[string]any{
					"type":     in.ObfsType,
					"settings": map[string]any{"password": in.ObfsPassword},
				},
			},
		}
	}
	if in.UpMbps > 0 || in.DownMbps > 0 || in.IgnoreClientBandwidth {
		if finalmask == nil {
			finalmask = map[string]any{}
		}
		congestion := "brutal"
		if in.IgnoreClientBandwidth && in.UpMbps > 0 {
			congestion = "force-brutal"
		}
		qp := map[string]any{
			"congestion": congestion,
		}
		if in.UpMbps > 0 {
			qp["brutalUp"] = fmt.Sprintf("%d mbps", in.UpMbps)
		}
		if in.DownMbps > 0 {
			qp["brutalDown"] = fmt.Sprintf("%d mbps", in.DownMbps)
		}
		finalmask["quicParams"] = qp
	}
	if finalmask != nil {
		streamSettings["finalmask"] = finalmask
	}

	out := map[string]any{
		"tag":      firstNonEmpty(in.Tag, "hy2-in"),
		"protocol": "hysteria",
		"listen":   core.DefaultListen(in.Listen),
		"port":     in.Port,
		"settings": map[string]any{
			"version": 2,
			"clients": []any{},
		},
		"streamSettings": streamSettings,
	}
	if in.UpMbps > 0 {
		out["up_mbps"] = in.UpMbps
	}
	if in.DownMbps > 0 {
		out["down_mbps"] = in.DownMbps
	}
	if in.IgnoreClientBandwidth {
		out["ignore_client_bandwidth"] = true
	}
	return out, nil
}

func marshalOutboundIR(out core.OutboundIR) (map[string]any, error) {
	switch strings.ToLower(strings.TrimSpace(out.Protocol)) {
	case "direct", "freedom":
		return map[string]any{
			"protocol": "freedom",
			"tag":      firstNonEmpty(out.Tag, "direct"),
		}, nil
	case "block", "blackhole":
		return map[string]any{
			"protocol": "blackhole",
			"tag":      firstNonEmpty(out.Tag, "block"),
		}, nil
	case "shadowsocks", "ss":
		return map[string]any{
			"protocol": "shadowsocks",
			"tag":      out.Tag,
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address":  out.Server,
						"port":     out.Port,
						"method":   out.Method,
						"password": out.Password,
					},
				},
			},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported outbound protocol %q", out.Protocol)
	}
}
