package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	gossh "golang.org/x/crypto/ssh"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

const (
	defaultConfigPath = "/etc/mini-agent-shell/ssh.json"
	defaultInboundTag = "ssh-in"
)

// Config is the native JSON configuration format for mini-agent-shell's `-core ssh` adapter.
type Config struct {
	HostKeyPath string          `json:"host_key_path,omitempty"`
	Inbounds    []InboundConfig `json:"inbounds"`
}

// InboundConfig describes one SSH tunnel listener and its per-inbound upstream target.
type InboundConfig struct {
	HostPrivateKey string `json:"host_private_key_ed25519,omitempty"`
	Tag            string `json:"tag"`
	Listen         string `json:"listen"`
	Port           int    `json:"port"`
	Upstream       string `json:"upstream,omitempty"`
}

// MarshalConfigIR renders a core-agnostic ConfigIR into the `-core ssh` JSON configuration.
func MarshalConfigIR(ir core.ConfigIR) ([]byte, error) {
	if len(ir.Inbounds) == 0 {
		return nil, fmt.Errorf("config IR has no inbounds")
	}

	outByTag := make(map[string]core.OutboundIR, len(ir.Outbounds))
	for _, ob := range ir.Outbounds {
		if t := strings.TrimSpace(ob.Tag); t != "" {
			outByTag[t] = ob
		}
	}
	routeByInbound := make(map[string]string, len(ir.Routes))
	for _, r := range ir.Routes {
		inTag := strings.TrimSpace(r.InboundTag)
		outTag := strings.TrimSpace(r.OutboundTag)
		if inTag != "" && outTag != "" {
			routeByInbound[inTag] = outTag
		}
	}

	var hostKeyPath string
	inbounds := make([]InboundConfig, 0, len(ir.Inbounds))
	for _, in := range ir.Inbounds {
		proto := strings.ToLower(strings.TrimSpace(in.Protocol))
		if proto != "ssh" && proto != "ssh-tunnel" {
			return nil, fmt.Errorf("ssh adapter MarshalConfig only supports ssh inbounds, got %q", in.Protocol)
		}
		if in.Port <= 0 || in.Port > 65535 {
			return nil, fmt.Errorf("ssh inbound %q has invalid port %d", in.Tag, in.Port)
		}
		if hostKeyPath == "" && in.SSH != nil && strings.TrimSpace(in.SSH.HostKeyPath) != "" {
			hostKeyPath = strings.TrimSpace(in.SSH.HostKeyPath)
		}

		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = defaultInboundTag
		}
		listen := core.DefaultListen(strings.TrimSpace(in.Listen))

		explicitRoute, hasRoute := routeByInbound[tag]
		outTag := explicitRoute
		if !hasRoute {
			outTag = strings.TrimSpace(ir.FinalOutbound)
		}

		upstream := "direct"
		switch {
		case outTag == "" || strings.EqualFold(outTag, "direct") || strings.EqualFold(outTag, "freedom"):
			upstream = "direct"
		case strings.EqualFold(outTag, "block") || strings.EqualFold(outTag, "blackhole"):
			if hasRoute {
				return nil, fmt.Errorf("ssh inbound %q cannot route to block outbound", tag)
			}
			upstream = "direct"
		default:
			ob, ok := outByTag[outTag]
			if !ok {
				return nil, fmt.Errorf("ssh inbound %q references unknown outbound %q", tag, outTag)
			}
			switch strings.ToLower(strings.TrimSpace(ob.Protocol)) {
			case "direct", "freedom":
				upstream = "direct"
			case "socks5", "socks":
				u, err := formatSocks5URL(ob.Server, ob.Port, ob.Username, ob.Password)
				if err != nil {
					return nil, fmt.Errorf("ssh inbound %q outbound %q: %w", tag, outTag, err)
				}
				upstream = u
			default:
				return nil, fmt.Errorf("ssh adapter MarshalConfig does not support outbound protocol %q on %q (use direct or socks5)", ob.Protocol, outTag)
			}
		}

		var key string
		if in.SSH != nil {
			key = in.SSH.HostPrivateKey
			if key != "" {
				if _, err := parseHostPrivateKey(key); err != nil {
					return nil, err
				}
			}
		}
		inbounds = append(inbounds, InboundConfig{HostPrivateKey: key,
			Tag:      tag,
			Listen:   listen,
			Port:     in.Port,
			Upstream: upstream,
		})
	}

	cfg := Config{
		HostKeyPath: hostKeyPath,
		Inbounds:    inbounds,
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func formatSocks5URL(host string, port int, user, pass string) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" || port <= 0 || port > 65535 {
		return "", fmt.Errorf("socks5 upstream requires valid host and port (got %q:%d)", host, port)
	}
	u := &url.URL{
		Scheme: "socks5",
		Host:   net.JoinHostPort(h, strconv.Itoa(port)),
	}
	if user != "" || pass != "" {
		if pass != "" {
			u.User = url.UserPassword(user, pass)
		} else {
			u.User = url.User(user)
		}
	}
	return u.String(), nil
}

func parseAndNormalizeConfig(raw []byte, opts core.AttachOptions) (Config, error) {
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse ssh config json: %w", err)
	}
	return normalizeConfig(cfg, opts)
}

func normalizeConfig(cfg Config, opts core.AttachOptions) (Config, error) {
	if len(cfg.Inbounds) == 0 {
		return Config{}, fmt.Errorf("ssh config contains no inbounds")
	}
	cfg.HostKeyPath = strings.TrimSpace(cfg.HostKeyPath)

	overrideTag := strings.TrimSpace(opts.InboundTag)
	if len(cfg.Inbounds) == 1 {
		if overrideTag != "" {
			cfg.Inbounds[0].Tag = overrideTag
		} else if strings.TrimSpace(cfg.Inbounds[0].Tag) == "" {
			cfg.Inbounds[0].Tag = defaultInboundTag
		}
	} else if overrideTag != "" {
		for _, item := range cfg.Inbounds {
			if strings.TrimSpace(item.Tag) == overrideTag {
				cfg.Inbounds = []InboundConfig{item}
				break
			}
		}
	}

	var egressFallback string
	if ep := opts.EgressProxy; ep != nil && strings.TrimSpace(ep.Host) != "" && ep.Port > 0 {
		u, err := formatSocks5URL(ep.Host, ep.Port, ep.Username, ep.Password)
		if err != nil {
			return Config{}, fmt.Errorf("build egress fallback url: %w", err)
		}
		egressFallback = u
	}

	seenTags := make(map[string]struct{}, len(cfg.Inbounds))
	for i := range cfg.Inbounds {
		inb := &cfg.Inbounds[i]
		inb.Tag = strings.TrimSpace(inb.Tag)
		if inb.Tag == "" {
			return Config{}, fmt.Errorf("inbounds[%d]: tag is empty", i)
		}
		if _, dup := seenTags[inb.Tag]; dup {
			return Config{}, fmt.Errorf("duplicate ssh inbound tag %q", inb.Tag)
		}
		seenTags[inb.Tag] = struct{}{}

		inb.Listen = core.DefaultListen(strings.TrimSpace(inb.Listen))
		if inb.Port < 0 || inb.Port > 65535 {
			return Config{}, fmt.Errorf("inbound %q: invalid port %d", inb.Tag, inb.Port)
		}

		up := strings.TrimSpace(inb.Upstream)
		if (up == "" || strings.EqualFold(up, "direct")) && egressFallback != "" {
			up = egressFallback
		}
		if up == "" {
			up = "direct"
		}
		if _, err := parseSSHUpstream(up); err != nil {
			return Config{}, fmt.Errorf("inbound %q: %w", inb.Tag, err)
		}
		inb.Upstream = up
	}

	return cfg, nil
}

// LoadOrCreateHostKey loads an existing OpenSSH private key from hostKeyPath,
// generates an in-memory Ed25519 key when hostKeyPath is empty, or generates
// and atomically persists a 0600 OpenSSH Ed25519 private key if missing on disk.
func LoadOrCreateHostKey(hostKeyPath string) (gossh.Signer, error) {
	p := strings.TrimSpace(hostKeyPath)
	if p == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate in-memory ssh ed25519 host key: %w", err)
		}
		return gossh.NewSignerFromKey(priv)
	}

	data, err := os.ReadFile(p)
	if err == nil {
		signer, parseErr := gossh.ParsePrivateKey(data)
		if parseErr != nil {
			return nil, fmt.Errorf("parse ssh host key %q: %w", p, parseErr)
		}
		return signer, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ssh host key %q: %w", p, err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ssh ed25519 host key: %w", err)
	}
	pemBlock, err := gossh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, fmt.Errorf("marshal ssh ed25519 host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(pemBlock)
	signer, err := gossh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("verify generated ssh host key: %w", err)
	}

	if dir := filepath.Dir(p); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir ssh host key directory %q: %w", dir, err)
		}
	}
	if err := core.WriteFileWithMeta(p, ".ssh-host-key-*.tmp", pemBytes, nil); err != nil {
		return nil, fmt.Errorf("persist ssh host key %q: %w", p, err)
	}
	return signer, nil
}

// resolveSSHUsername resolves the SSH tunnel username for a panel user:
// u.UUID primary (matching Xboard ClashMeta buildSsh username == uuid),
// falling back to an explicit non-numeric Name or numeric ID for local users.json.
func resolveSSHUsername(u panelapi.User) string {
	if v := strings.TrimSpace(u.UUID); v != "" {
		return v
	}
	idStr := ""
	if u.ID > 0 {
		idStr = strconv.Itoa(u.ID)
	}
	if name := strings.TrimSpace(u.Name); name != "" && name != idStr {
		return name
	}
	return idStr
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func parseHostPrivateKey(raw string) (gossh.Signer, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "-----BEGIN ") {
		key, err := gossh.ParsePrivateKey([]byte(s))
		if err != nil || key.PublicKey().Type() != gossh.KeyAlgoED25519 {
			return nil, fmt.Errorf("invalid Ed25519 host key")
		}
		return key, nil
	}
	seed, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		seed, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid Ed25519 seed")
	}
	return gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

type ExportedHostKey struct {
	PublicKeyAuthorized string `json:"public_key_authorized"`
	FingerprintSHA256   string `json:"fingerprint_sha256"`
	PrivateKeyPEM       string `json:"private_key_pem,omitempty"`
}

func ExportHostKey(keyPath string) (ExportedHostKey, error) {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return ExportedHostKey{}, err
	}
	key, err := parseHostPrivateKey(string(b))
	if err != nil {
		return ExportedHostKey{}, err
	}
	if !strings.HasPrefix(strings.TrimSpace(string(b)), "-----BEGIN ") {
		return ExportedHostKey{}, fmt.Errorf("expected PEM host key file")
	}
	pub := key.PublicKey()
	return ExportedHostKey{PublicKeyAuthorized: strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub))), FingerprintSHA256: gossh.FingerprintSHA256(pub), PrivateKeyPEM: string(b)}, nil
}
