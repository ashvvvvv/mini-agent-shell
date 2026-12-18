package egress

import (
	"io"
	"net"
	"testing"
	"time"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

func TestChainRoutesAndSharedLimiters(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tcp, udp, cleanup := startEchoServers(t)
	defer cleanup()
	routes := map[string]string{"direct": "direct"}
	targets := map[string]*core.TrafficHook{}
	for _, ref := range []string{"bound", "selected"} {
		h := core.NewTrafficHook(nil)
		up, err := StartServer(Options{Username: ref, Password: "pw", InboundTag: "mock", AccountTraffic: true}, h)
		check(err)
		defer up.Close()
		routes[ref] = "socks5://" + ref + ":pw@" + up.Addr()
		targets[ref] = h
	}
	v := panelapi.SyncResponse{SchemaVersion: 2, Users: []panelapi.User{{ID: 8, UUID: "base", SpeedLimit: 20}},
		Outbounds: map[string]panelapi.OutboundSpec{"bound": {ID: 10, Type: "socks", Server: "x", ServerPort: 1234}, "selected": {ID: 11, Type: "socks5", Server: "y", ServerPort: 4567}},
		Nodes: []panelapi.SyncNode{
			{NodeID: "1", NodeType: "vless", Tag: "in", OutboundRef: "bound", ExtraOutbounds: []string{"selected"}, UserIDs: []int{8}, RelayUUID: "internal", ChainLinks: []panelapi.ChainLink{{UserID: 8, OutboundRef: "selected"}, {UserID: 8, OutboundRef: "bound"}}},
			{NodeID: "2", NodeType: "vless", Tag: "other", OutboundRef: "direct", UserIDs: []int{8}},
		}}
	by, err := v.ResolveUsersByInbound()
	check(err)
	users := core.NewUserManager(40)
	check(users.ApplyEngineByInbound(nil, by))
	alias := panelapi.ChainUUID("base", 11)
	nr, nw, rx, tx := users.DirectionalLimiters("base")
	_, _, ar, at := users.DirectionalLimiters(alias)
	rn, wn, rr, rt := users.DirectionalLimiters("internal")
	if nr != rn || nw != wn || rr != nil || rt != nil || rx == nil || rx != ar || tx != at || len(users.ActiveIDs()) != 1 || users.Resolve(alias) != "8" {
		t.Fatal("incorrect limiter sharing")
	}
	if uid, ref, id, relay, ok := users.ResolveRoute("in", alias); !ok || uid != 8 || ref != "selected" || id != 11 || relay {
		t.Fatal("missing chain")
	}
	if _, ref, _, relay, ok := users.ResolveRoute("in", "internal"); !ok || !relay || ref != "bound" {
		t.Fatal("missing relay")
	}
	if uid, ref, id, _, ok := users.ResolveRoute("other", "base"); !ok || uid != 8 || ref != "direct" || id != 0 {
		t.Fatal("cross-inbound default")
	}
	if users.IsActiveOnInbound("other", alias) || users.IsActiveOnInbound("other", "internal") {
		t.Fatal("leaked chain or relay")
	}
	old := users.InboundSnapshot("in")
	if len(old) != 4 || old[8].UUID != "base" {
		t.Fatal(old)
	}
	hook := core.NewTrafficHook(users)
	srv, err := StartServer(Options{AllowDynamicUsers: true, AccountDynamicUsers: true, InboundTag: "in"}, hook)
	check(err)
	defer srv.Close()
	check(srv.SetUpstreams(routes, map[string]string{"in": "bound", "other": "direct"}))
	dial := func(name string) net.Conn {
		t.Helper()
		c, status := dialSocks5WithCreds(t, srv.Addr(), name, srv.Endpoint().Password)
		if status != 0 {
			t.Fatal(name, status)
		}
		check(c.SetDeadline(time.Now().Add(4 * time.Second)))
		return c
	}
	for name, payload := range map[string]string{"base": "123", "in|" + alias: "ABCD"} {
		c := dial(name)
		socks5Connect(t, c, tcp)
		_, err = c.Write([]byte(payload))
		check(err)
		buf := make([]byte, len(payload))
		_, err = io.ReadFull(c, buf)
		check(err)
		if string(buf) != payload {
			t.Fatal(string(buf))
		}
		c.Close()
	}
	ctrl := dial(alias)
	u, err := net.DialUDP("udp", nil, socks5UDPAssociate(t, ctrl))
	check(err)
	defer u.Close()
	check(u.SetDeadline(time.Now().Add(4 * time.Second)))
	_, err = u.Write(buildTestUDPDatagram(udp, []byte("56")))
	check(err)
	buf := make([]byte, 1024)
	n, err := u.Read(buf)
	check(err)
	if string(buf[n-2:n]) != "56" {
		t.Fatal("missing UDP response")
	}
	ctrl.Close()
	srv.Drain()
	if counts := hook.Snapshot(false); len(counts) != 2 || counts["in@10"]["8"] != [2]int64{3, 3} || counts["in@11"]["8"] != [2]int64{6, 6} {
		t.Fatal(counts)
	}
	for ref, want := range map[string]int64{"bound": 3, "selected": 6} {
		for until := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
			got := targets[ref].Snapshot(false)["mock"][ref]
			if got == [2]int64{want, want} {
				break
			}
			if time.Now().After(until) {
				t.Fatal(ref, got)
			}
		}
	}
	v.Nodes[0].ChainLinks = v.Nodes[0].ChainLinks[1:]
	by, err = v.ResolveUsersByInbound()
	check(err)
	removed, added := core.UserChanges(old, by["in"])
	if len(removed) != 1 || removed[0].UUID != alias || len(added) != 0 {
		t.Fatal(removed, added)
	}
	check(users.ApplyEngineByInbound(nil, by))
	if _, r := users.Limiters("base"); r != rx || users.IsActiveOnInbound("in", alias) {
		t.Fatal("alias revocation affected base or failed")
	}
}

func TestStaticRouteUsersDispatchWithoutDoubleCounting(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tcp, _, cleanup := startEchoServers(t)
	defer cleanup()

	boundHook := core.NewTrafficHook(nil)
	boundUp, err := StartServer(Options{Username: "b", Password: "pw", InboundTag: "m", AccountTraffic: true}, boundHook)
	check(err)
	defer boundUp.Close()

	selHook := core.NewTrafficHook(nil)
	selUp, err := StartServer(Options{Username: "s", Password: "pw", InboundTag: "m", AccountTraffic: true}, selHook)
	check(err)
	defer selUp.Close()

	// Unauthenticated server must reject SetRouteUsers.
	unauth, err := StartServer(Options{}, nil)
	check(err)
	defer unauth.Close()
	if err := unauth.SetRouteUsers(map[string]string{"rt_11": "selected"}); err == nil {
		t.Fatal("expected error for unauthenticated SetRouteUsers")
	}

	hook := core.NewTrafficHook(core.NewUserManager(0))
	srv, err := StartServer(Options{RequireAuth: true, InboundTag: "hy"}, hook)
	check(err)
	defer srv.Close()
	check(srv.SetUpstreams(map[string]string{
		"bound":    "socks5://b:pw@" + boundUp.Addr(),
		"selected": "socks5://s:pw@" + selUp.Addr(),
	}, map[string]string{"hy": "bound"}))
	if err := srv.SetRouteUsers(map[string]string{"rt_11": "missing"}); err == nil {
		t.Fatal("expected error for unknown upstream ref")
	}
	check(srv.SetRouteUsers(map[string]string{"rt_11": "selected"}))

	ep := srv.Endpoint()
	if c, status := dialSocks5WithCreds(t, srv.Addr(), "rt_11", "wrong"); status == 0 {
		c.Close()
		t.Fatal("accepted wrong password for route user")
	}
	send := func(user, payload string) {
		t.Helper()
		c, status := dialSocks5WithCreds(t, srv.Addr(), user, ep.Password)
		if status != 0 {
			t.Fatalf("user %q auth status %d", user, status)
		}
		defer c.Close()
		check(c.SetDeadline(time.Now().Add(4 * time.Second)))
		socks5Connect(t, c, tcp)
		_, err := c.Write([]byte(payload))
		check(err)
		buf := make([]byte, len(payload))
		_, err = io.ReadFull(c, buf)
		check(err)
		if string(buf) != payload {
			t.Fatalf("got %q, want %q", buf, payload)
		}
	}
	send(ep.Username, "123")
	send("rt_11", "ABCD")
	srv.Drain()

	if snap := hook.Snapshot(false); len(snap) != 0 {
		t.Fatalf("expected no double counting on shell hook, got %+v", snap)
	}
	for name, h := range map[string]*core.TrafficHook{"b": boundHook, "s": selHook} {
		want := int64(3)
		if name == "s" {
			want = 4
		}
		for until := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
			if got := h.Snapshot(false)["m"][name]; got == [2]int64{want, want} {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("upstream %s missing expected traffic %d: %+v", name, want, h.Snapshot(false))
			}
		}
	}
}
