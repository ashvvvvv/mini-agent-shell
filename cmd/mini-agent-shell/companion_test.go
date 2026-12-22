package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"mini-agent-shell/panelapi"
)

func companionTopology() panelapi.SyncResponse {
	v := sshTopology(3, 443)
	const uuid = "ff96a71d-b182-4b55-892f-d3b47c66dc54"
	v.Outbounds = map[string]panelapi.OutboundSpec{
		"main":   {Type: "socks5", ID: 20, Server: "127.0.0.1", ServerPort: 1090, Username: "x", Password: "p@ss"},
		"ss":     {Type: "ss", ID: 21, Server: "192.0.2.2", ServerPort: 9000, Method: "aes-128-gcm", Password: "pw"},
		"vless":  {Type: "vless", ID: 22, Server: "192.0.2.3", ServerPort: 443, UUID: uuid, Security: "reality", Flow: "xtls-rprx-vision", ServerName: "example.com", PublicKey: "BLaWO8KGZfcKYH6TNMIJw2i23US_FNeX0RMfaQJlryE", ShortID: "ab09"},
		"hy":     {Type: "hy2", ID: 23, Server: "192.0.2.4", ServerPort: 443, Password: "secret", UpMbps: 40, DownMbps: 70, Obfs: "salamander", ObfsPassword: "pw", ServerName: "example.org"},
		"tr":     {Type: "trojan", ID: 24, Server: "192.0.2.5", ServerPort: 443, Password: "pw", Security: "tls", ALPN: []string{"h2"}, Network: "grpc", ServiceName: "service"},
		"at":     {Type: "anytls", ID: 25, Server: "192.0.2.6", ServerPort: 443, Password: "pw", AllowInsecure: true},
		"vm":     {Type: "vmess", ID: 26, Server: "192.0.2.7", ServerPort: 443, UUID: uuid, Cipher: "aes-128-gcm", Security: "tls", Network: "ws", Host: "web.example.org", Path: "/abc"},
		"tuic":   {Type: "tuic", ID: 27, Server: "192.0.2.8", ServerPort: 443, UUID: uuid, Password: "pw"},
		"client": {Type: "mieru", ID: 28, Server: "192.0.2.9", Username: "user", Password: "pw", MTU: 1350, Multiplex: "low", PortBindings: []panelapi.MieruPortBinding{{PortRange: "9100-9102", Protocol: "udp"}, {Port: 9010, Protocol: "TCP"}}},
		"unused": {Type: "mieru", ServerPort: 9001},
	}
	v.Nodes[0].OutboundRef = "main"
	v.Nodes[0].ExtraOutbounds = []string{"ss", "vless", "hy", "tr", "at", "vm", "tuic", "client", "ss", "direct"}
	return v
}

func TestCompanionMux(t *testing.T) {
	v := companionTopology()
	v.Nodes = append(v.Nodes, panelapi.SyncNode{NodeID: "42", NodeType: "ssh", OutboundRef: "ss", ExtraOutbounds: []string{"client", "other"}})
	v.Outbounds["other"] = panelapi.OutboundSpec{Type: "mieru", Server: "example.org", ServerPort: 7001, Username: "a", Password: "b"}
	var p routingPlan
	must(t, p.prepare(v))
	if len(p.children) != 3 || p.routes["direct"] != "direct" || p.routes["unused"] != "" || p.routes["main"] != "socks5://x:p%40ss@127.0.0.1:1090" {
		t.Fatal("incorrect grouping", p.routes)
	}
	box := p.children[0]
	in := box.config["inbounds"].([]object)
	if box.name != "singbox" || len(in) != 1 || in[0]["listen"] != "127.0.0.1" || in[0]["type"] != "socks" || in[0]["listen_port"] != box.port {
		t.Fatal(in)
	}
	users := in[0]["users"].([]object)
	rules := box.config["route"].(object)["rules"].([]object)
	outs := box.config["outbounds"].([]object)
	want := []string{"shadowsocks", "vless", "hysteria2", "trojan", "anytls", "vmess", "tuic"}
	if len(outs) != len(want) || len(users) != len(want) || len(rules) != len(want) {
		t.Fatal(box.config)
	}
	secrets := map[string]bool{}
	for i, out := range outs {
		ref := out["tag"].(string)
		u, err := url.Parse(p.routes[ref])
		must(t, err)
		pw, _ := u.User.Password()
		if out["type"] != want[i] || u.User.Username() != ref || pw == "" || secrets[pw] || users[i]["username"] != ref || users[i]["password"] != pw || rules[i]["auth_user"].([]string)[0] != ref || rules[i]["outbound"] != ref {
			t.Fatal(ref)
		}
		secrets[pw] = true
	}
	if outs[1]["tls"].(object)["reality"].(object)["short_id"] != "ab09" || outs[2]["obfs"].(object)["type"] != "salamander" || outs[3]["transport"].(object)["service_name"] != "service" || outs[5]["security"] != "aes-128-gcm" {
		t.Fatal(outs)
	}
	for _, child := range p.children[1:] {
		cfg := child.config
		ref := cfg["activeProfile"].(string)
		u, err := url.Parse(p.routes[ref])
		must(t, err)
		pw, _ := u.User.Password()
		auth := cfg["socks5Authentication"].([]object)[0]
		if child.name != "mieru-"+ref || cfg["rpcPort"] != 0 || cfg["socks5ListenLAN"] != false || cfg["socks5Port"] != child.port || auth["user"] != ref || auth["password"] != pw {
			t.Fatal(cfg)
		}
		profile := cfg["profiles"].([]object)[0]
		server := profile["servers"].([]object)[0]
		bindings := server["portBindings"].([]object)
		if ref == "client" {
			if profile["profileName"] != ref || profile["user"].(object)["name"] != "user" || profile["mtu"] != 1350 || profile["multiplexing"].(object)["level"] != "MULTIPLEXING_LOW" || server["ipAddress"] != "192.0.2.9" || bindings[0]["portRange"] != "9100-9102" || bindings[0]["protocol"] != "UDP" {
				t.Fatal(profile)
			}
		} else if server["domainName"] != "example.org" || bindings[0]["port"] != 7001 {
			t.Fatal(server)
		}
	}
}

func TestCompanionProcesses(t *testing.T) {
	for _, name := range []string{"MINI_AGENT_SINGBOX_OUT_BIN", "MINI_AGENT_MIERU_BIN"} {
		if os.Getenv(name) == "" {
			t.Skip("set companion binary paths for the live check")
		}
	}
	c := testOptions(t, "ssh")
	v := companionTopology()
	ln, port := localPort(t)
	ln.Close()
	v.Nodes[0].ServerPort = port
	r, err := newV2(t.Context(), c)
	must(t, err)
	defer r.closeData()
	must(t, r.slots.WriteCandidate(v))
	must(t, r.boot(t.Context()))
	children := r.companions
	if len(children) != 2 {
		t.Fatal(len(children))
	}
	for _, child := range children {
		path := filepath.Join(c.dir, "outbound-companion."+child.name+".json")
		data, err := os.ReadFile(path)
		must(t, err)
		if !json.Valid(data) || !processAlive(child.cmd.Process) {
			t.Fatal(child.name)
		}
		if child.name == "singbox" {
			if !slices.Equal(child.cmd.Args[1:], []string{"run", "-c", path}) || os.Getenv("GOMEMLIMIT") == "" && !slices.Contains(child.cmd.Env, "GOMEMLIMIT=192MiB") {
				t.Fatal(child.cmd.Args)
			}
		} else if !slices.Contains(child.cmd.Env, "MIERU_CONFIG_JSON_FILE="+path) {
			t.Fatal("wrong Mieru path")
		}
	}
	front := r.engine
	tag := v.Nodes[0].InboundTag()
	for _, active := range []bool{true, false} {
		v.Nodes[0].ChainLinks = nil
		v.UsersRev = "revoked"
		if active {
			v.UsersRev = "selected"
			v.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
		}
		must(t, r.applyHot(t.Context(), v))
		saved, err := r.slots.LastGood()
		must(t, err)
		_, ref, _, _, ok := r.users.ResolveRoute(tag, panelapi.ChainUUID("sample", 21))
		if ok != active || ok && ref != "ss" || r.engine != front || saved.TopologyRev != 3 || !slices.Equal(saved.Nodes[0].ChainLinks, v.Nodes[0].ChainLinks) {
			t.Fatal("chain hot update failed", active)
		}
		for i, child := range children {
			if child != r.companions[i] || !processAlive(child.cmd.Process) {
				t.Fatal("companion restarted")
			}
		}
	}
	r.closeData()
	for _, child := range children {
		if child.cmd.ProcessState == nil || processAlive(child.cmd.Process) {
			t.Fatal("unreaped companion")
		}
	}
}

func TestEarlyCompanionExit(t *testing.T) {
	child := &companion{cmd: exec.Command(os.Args[0], "-test.run=^$")}
	must(t, child.cmd.Run())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := probeListeners(ctx, testOptions(t, "ssh"), sshTopology(1, 443), child)
	if err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatal(err)
	}
}
