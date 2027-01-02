package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/egress"
	"mini-agent-shell/panelapi"
)

type object = map[string]any

type companion struct {
	name     string
	port     int
	config   object
	cmd      *exec.Cmd
	exited   chan struct{}
	exitErr  error
	stopping atomic.Bool
}

func (c *companion) alive() bool {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return false
	}
	if c.exited != nil {
		select {
		case <-c.exited:
			return false
		default:
		}
	}
	return processAlive(c.cmd.Process)
}

type routingPlan struct {
	routes, defaults map[string]string
	children         []*companion
}

// One SOCKS listener for all sing-box routes, one per Mieru profile.
// Direct, SOCKS5, and standard Shadowsocks AEAD (without plugin) run natively
// inside egress without spawning an external companion process.
func (p *routingPlan) prepare(v panelapi.SyncResponse) error {
	p.routes = map[string]string{"direct": "direct"}
	p.defaults = make(map[string]string, len(v.Nodes))
	var box *companion
	var users, rules, outs []object
	for _, n := range v.Nodes {
		p.defaults[n.InboundTag()] = n.OutboundRef
		for _, ref := range append([]string{n.OutboundRef}, n.ExtraOutbounds...) {
			if p.routes[ref] != "" {
				continue
			}
			o := v.Outbounds[ref]
			kind := strings.ToLower(strings.TrimSpace(o.Type))
			switch kind {
			case "direct":
				p.routes[ref] = "direct"
				continue
			case "socks", "socks5":
			case "shadowsocks", "ss":
				method := cmp.Or(o.Method, o.Cipher)
				if strings.TrimSpace(o.Plugin) == "" && egress.IsNativeSSMethod(method) {
					u := url.URL{
						Scheme: "ss",
						User:   url.UserPassword(egress.CanonicalSSMethod(method), o.Password),
						Host:   net.JoinHostPort(o.Server, strconv.Itoa(o.ServerPort)),
					}
					p.routes[ref] = u.String()
					continue
				}
				fallthrough
			default:
				child := box
				if child == nil || kind == "mieru" {
					ln, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						return err
					}
					defer ln.Close() // reserve distinct ports until the plan is complete
					child = &companion{port: ln.Addr().(*net.TCPAddr).Port}
					p.children = append(p.children, child)
				}
				password := rand.Text()
				if kind == "mieru" {
					child.name = "mieru-" + url.QueryEscape(ref)
					cfg, err := mieruConfig(ref, password, child.port, o)
					if err != nil {
						return fmt.Errorf("mieru outbound %q: %w", ref, err)
					}
					child.config = cfg
				} else {
					box = child
					users = append(users, object{"username": ref, "password": password})
					rules = append(rules, object{"auth_user": []string{ref}, "action": "route", "outbound": ref})
					outs = append(outs, singboxOutbound(ref, kind, o))
				}
				o.Server, o.ServerPort, o.Username, o.Password = "127.0.0.1", child.port, ref, password
			}
			u := url.URL{Scheme: "socks5", Host: net.JoinHostPort(o.Server, strconv.Itoa(o.ServerPort))}
			if o.Username != "" || o.Password != "" {
				u.User = url.UserPassword(o.Username, o.Password)
			}
			p.routes[ref] = u.String()
		}
	}
	if box != nil {
		box.name = "singbox"
		box.config = object{
			"dns": object{
				"servers": []object{{"tag": "local", "type": "local"}},
			},
			"inbounds":  []object{{"type": "socks", "listen": "127.0.0.1", "listen_port": box.port, "users": users}},
			"outbounds": outs,
			"route": object{
				"default_domain_resolver": "local",
				"rules":                   rules,
			},
		}
	}
	return nil
}

func singboxOutbound(ref, kind string, o panelapi.OutboundSpec) object {
	out := object{"tag": ref, "server": o.Server, "server_port": o.ServerPort}
	switch kind {
	case "shadowsocks", "ss":
		out["type"], out["method"], out["password"] = "shadowsocks", cmp.Or(o.Method, o.Cipher), o.Password
		if o.Plugin != "" {
			out["plugin"], out["plugin_opts"] = o.Plugin, o.PluginOpts
		}
		return out
	case "vless":
		out["uuid"], out["flow"] = o.UUID, o.Flow
	case "vmess":
		out["uuid"], out["security"] = o.UUID, cmp.Or(o.Cipher, "auto")
	case "hysteria", "hysteria2", "hy2":
		kind = "hysteria2"
		out["password"], out["up_mbps"], out["down_mbps"] = o.Password, o.UpMbps, o.DownMbps
		if o.Obfs != "" && o.Obfs != "none" {
			out["obfs"] = object{"type": o.Obfs, "password": o.ObfsPassword}
		}
	case "tuic":
		out["uuid"], out["password"] = o.UUID, o.Password
	case "trojan", "anytls":
		out["password"] = o.Password
	}
	out["type"] = kind
	if o.Security == "tls" || o.Security == "reality" || kind == "hysteria2" || kind == "tuic" || kind == "anytls" {
		tls := object{"enabled": true, "server_name": o.ServerName, "insecure": o.AllowInsecure}
		if len(o.ALPN) > 0 {
			tls["alpn"] = o.ALPN
		}
		if o.Security == "reality" {
			tls["reality"] = object{"enabled": true, "public_key": o.PublicKey, "short_id": o.ShortID}
			o.Fingerprint = cmp.Or(o.Fingerprint, "chrome")
		}
		if o.Fingerprint != "" {
			tls["utls"] = object{"enabled": true, "fingerprint": o.Fingerprint}
		}
		out["tls"] = tls
	}
	switch o.Network {
	case "ws", "websocket":
		ws := object{"type": "ws", "path": o.Path}
		if o.Host != "" {
			ws["headers"] = object{"Host": o.Host}
		}
		out["transport"] = ws
	case "grpc":
		out["transport"] = object{"type": "grpc", "service_name": o.ServiceName}
	case "http", "h2":
		out["transport"] = object{"type": "http", "host": []string{o.Host}, "path": o.Path}
	case "httpupgrade":
		out["transport"] = object{"type": "httpupgrade", "host": o.Host, "path": o.Path}
	}
	return out
}

func mieruConfig(ref, password string, port int, o panelapi.OutboundSpec) (object, error) {
	if len(o.PortBindings) == 0 {
		o.PortBindings = []panelapi.MieruPortBinding{{Port: o.ServerPort, Protocol: "TCP"}}
	}
	var bindings []object
	for _, b := range o.PortBindings {
		entry := object{"protocol": strings.ToUpper(cmp.Or(b.Protocol, "TCP"))}
		if p, err := strconv.Atoi(strings.TrimSpace(b.PortRange)); err == nil && p > 0 {
			entry["port"] = p
		} else if b.PortRange != "" {
			entry["portRange"] = b.PortRange
		} else {
			entry["port"] = b.Port
		}
		bindings = append(bindings, entry)
	}
	key := "domainName"
	if net.ParseIP(o.Server) != nil {
		key = "ipAddress"
	}
	level := strings.TrimPrefix(strings.ToUpper(o.Multiplex), "MULTIPLEXING_")
	profile := object{"profileName": ref, "user": object{"name": o.Username, "password": o.Password},
		"servers": []object{{key: o.Server, "portBindings": bindings}}, "mtu": cmp.Or(o.MTU, 1400),
		"multiplexing": object{"level": "MULTIPLEXING_" + cmp.Or(level, "DEFAULT")}}
	if tp := strings.TrimSpace(o.TrafficPattern); tp != "" {
		tpObj, err := core.ParseMieruTrafficPattern(tp)
		if err != nil {
			return nil, fmt.Errorf("invalid traffic_pattern: %w", err)
		}
		if len(tpObj) > 0 {
			profile["trafficPattern"] = tpObj
		}
	}
	return object{"activeProfile": ref, "profiles": []object{profile}, "rpcPort": 0, "socks5Port": port,
		"socks5ListenLAN": false, "socks5Authentication": []object{{"user": ref, "password": password}}}, nil
}

func checkSingbox(ctx context.Context, bin, dir string, data []byte) error {
	tmp, err := core.WriteTempFilePreservingMeta(filepath.Join(dir, "check.json"), ".check-*.json", data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := exec.CommandContext(ctx, bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("sing-box check: %w: %s", err, msg)
		}
		return fmt.Errorf("sing-box check: %w", err)
	}
	return nil
}

func (c *companion) start(ctx context.Context, dir string) error {
	path, err := filepath.Abs(filepath.Join(dir, "outbound-companion."+c.name+".json"))
	if err != nil {
		return err
	}
	data, err := json.Marshal(c.config)
	if err != nil {
		return err
	}
	if c.name == "singbox" {
		bin, needDownload := resolveSingboxBinary(dir)
		if needDownload {
			return fmt.Errorf("%w: sing-box binary not found", errCompanionDownloadFailed)
		}
		if err = checkSingbox(ctx, bin, dir, data); err != nil {
			return err
		}
		c.cmd = exec.Command(bin, "run", "-c", path)
		if os.Getenv("GOMEMLIMIT") == "" {
			c.cmd.Env = append(os.Environ(), "GOMEMLIMIT=192MiB")
		}
	} else {
		c.cmd = exec.Command(cmp.Or(os.Getenv("MINI_AGENT_MIERU_BIN"), "mieru"), "run")
		env := slices.DeleteFunc(os.Environ(), func(k string) bool { return strings.HasPrefix(k, "MIERU_CONFIG_FILE=") })
		c.cmd.Env = append(env, "MIERU_CONFIG_JSON_FILE="+path)
	}
	if err = core.WriteFileWithMeta(path, ".companion-*.json", data, nil); err != nil {
		return err
	}
	c.config = nil
	if err = c.cmd.Start(); err != nil {
		return err
	}
	c.exited = make(chan struct{})
	go func() {
		c.exitErr = c.cmd.Wait()
		close(c.exited)
	}()
	return nil
}

func (c *companion) close() {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	c.stopping.Store(true)
	p := c.cmd.Process
	if c.exited != nil {
		if p.Signal(syscall.SIGTERM) == nil {
			select {
			case <-c.exited:
				return
			case <-time.After(time.Second):
			}
		}
		_ = p.Kill()
		<-c.exited
		return
	}
	if p.Signal(syscall.SIGTERM) == nil {
		for until := time.Now().Add(time.Second); time.Now().Before(until) && processAlive(p); {
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = p.Kill()
	_ = c.cmd.Wait()
}
