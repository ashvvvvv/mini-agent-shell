package ssh

import (
	"io"
	"net"
	"testing"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func TestNativeChainAndRelay(t *testing.T) {
	mock := func(reply string) *mockSocks5Upstream {
		return startMockSocks5Upstream(t, "account", "pw", func(c net.Conn, _ string, _ int) {
			if data, err := io.ReadAll(c); err == nil && string(data) == "go" {
				io.WriteString(c, reply)
			}
		})
	}
	one, two := mock("one"), mock("two")
	m := core.NewUserManager(0)
	h := core.NewTrafficHook(m)
	cfg := Config{Inbounds: []InboundConfig{{Tag: "ssh", Listen: "127.0.0.1"}}}
	engine, err := NewEngineFromConfig(cfg, core.AttachOptions{Upstreams: map[string]string{"a": one.URL(), "b": two.URL()}}, h)
	if err != nil {
		t.Fatal(err)
	}
	if err = engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	v := panelapi.SyncResponse{SchemaVersion: 2, Users: []panelapi.User{{ID: 12, UUID: "account", Password: "password"}},
		Nodes:     []panelapi.SyncNode{{NodeType: "ssh", NodeID: "8", Tag: "ssh", UserIDs: []int{12}, OutboundRef: "a", ExtraOutbounds: []string{"b"}, RelayUUID: "landing", ChainLinks: []panelapi.ChainLink{{UserID: 12, OutboundRef: "b"}}}},
		Outbounds: map[string]panelapi.OutboundSpec{"a": {Type: "socks", Server: "x", ServerPort: 1, ID: 17}, "b": {Type: "socks", Server: "y", ServerPort: 2, ID: 18}}}
	by, err := v.ResolveUsersByInbound()
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ApplyEngineByInbound(engine, by); err != nil {
		t.Fatal(err)
	}
	alias := panelapi.ChainUUID("account", 18)
	for _, tc := range []struct{ name, pass, want string }{{"account", "password", "one"}, {alias, alias, "two"}, {"landing", "landing", "one"}} {
		client, err := dialSSHClient(engine.BoundAddr("ssh"), tc.name, tc.pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := openDirectTCPIP(client, "api.example.org", 443)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(ch, "go"); err != nil {
			t.Fatal(err)
		}
		if err = ch.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(ch)
		if err != nil || string(data) != tc.want {
			t.Fatal(string(data), err)
		}
		ch.Close()
		client.Close()
	}
	engine.Close()
	counts := h.SnapshotDelta()
	if len(one.Requests()) != 2 || len(two.Requests()) != 1 || counts["ssh@17"]["12"] != [2]int64{2, 3} || counts["ssh@18"]["12"] != [2]int64{2, 3} || counts["ssh"]["__relay__"] != [2]int64{2, 3} {
		t.Fatal(counts)
	}
}
