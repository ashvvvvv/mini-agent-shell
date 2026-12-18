package main

import (
	"slices"
	"strings"
	"testing"

	"mini-agent-shell/panelapi"
)

func TestChainHotMergeAndFailedRevision(t *testing.T) {
	old := companionTopology()
	incoming := companionTopology()
	incoming.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
	next, changed := mergeHot(old, incoming)
	if !changed || next.TopologyRev != old.TopologyRev || len(old.Nodes[0].ChainLinks) != 0 || !slices.Equal(next.Nodes[0].ChainLinks, incoming.Nodes[0].ChainLinks) {
		t.Fatal(next)
	}
	if _, changed = mergeHot(next, incoming); changed {
		t.Fatal("stable link reapplied")
	}
	incoming.TopologyRev++
	incoming.UsersRev = "updated"
	incoming.Outbounds["new"] = panelapi.OutboundSpec{Type: "direct", ID: 50}
	incoming.Nodes[0].OutboundRef = "new"
	incoming.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "new"}, {UserID: 1, OutboundRef: "vless"}}
	next, changed = mergeHot(next, incoming)
	if !changed || next.TopologyRev != old.TopologyRev || next.UsersRev != "updated" || next.Nodes[0].OutboundRef != "main" || len(next.Nodes[0].ChainLinks) != 1 || next.Nodes[0].ChainLinks[0].OutboundRef != "vless" || len(incoming.Nodes[0].ChainLinks) != 2 {
		t.Fatal(next.Nodes)
	}
	must(t, next.Validate())
	incoming.Nodes = nil
	next, changed = mergeHot(next, incoming)
	if !changed || len(next.Nodes[0].ChainLinks)+len(next.Nodes[0].UserIDs) != 0 {
		t.Fatal("detached credentials retained")
	}
}

func TestSampleChainDefaultAndRelay(t *testing.T) {
	r, err := newV2(t.Context(), testOptions(t, "ssh"))
	must(t, err)
	r.active = companionTopology()
	n := &r.active.Nodes[0]
	n.RelayUUID = "inside"
	n.ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
	r.engine = &lifecycleEngine{hook: r.hook}
	by, err := r.active.ResolveUsersByInbound()
	must(t, err)
	must(t, r.users.ApplyEngineByInbound(nil, by))
	tag := n.InboundTag()
	r.hook.Storage(tag, "inside").UpCounter.Add(999)
	r.hook.Storage(tag, "__relay__").DownCounter.Add(999)
	r.hook.Storage(tag+"@20", "sample").UpCounter.Add(3)
	r.hook.Storage(tag+"@20", "1").UpCounter.Add(5)
	r.hook.Storage(tag+"@21", panelapi.ChainUUID("sample", 21)).DownCounter.Add(6)
	must(t, r.sample(t.Context(), false))
	must(t, r.sample(t.Context(), false))
	p := r.box.State.Pending
	if len(p) != 2 || p["ssh:41@20"][1] != [2]int64{8, 0} || p["ssh:41@21"][1] != [2]int64{0, 6} {
		t.Fatal(p)
	}
	if len(r.hook.SnapshotDelta()) != 0 {
		t.Fatal("uncommitted counters")
	}
}

func TestStaticDefaultBilling(t *testing.T) {
	r, err := newV2(t.Context(), testOptions(t, "mita"))
	must(t, err)
	r.active = companionTopology()
	n := &r.active.Nodes[0]
	n.NodeType, n.Tag = "mieru", "ssh-41-in" // lifecycleEngine's fixed stats tag
	n.RelayUUID = "landing"
	r.engine = &lifecycleEngine{hook: r.hook}
	by, err := r.active.ResolveUsersByInbound()
	must(t, err)
	must(t, r.users.ApplyEngineByInbound(nil, by))
	r.hook.Storage(n.Tag, "landing").DownCounter.Add(100)
	must(t, r.sample(t.Context(), false))
	if p := r.box.State.Pending; len(p) != 1 || p["mieru:41@20"][1] != [2]int64{7, 0} {
		t.Fatal(p)
	}
}

func TestStaticFallbackStillRevokesUsers(t *testing.T) {
	r, err := newV2(t.Context(), testOptions(t, "mita"))
	must(t, err)
	old := companionTopology()
	old.Nodes[0].NodeType = "mieru"
	old.Nodes[0].Tag = "ssh-41-in"
	old.Nodes[0].UserIDs = []int{1, 2}
	old.Users = append(old.Users, panelapi.User{ID: 2, UUID: "revoke"})
	must(t, r.slots.WriteCandidate(old))
	must(t, r.slots.PromoteCandidate())
	r.active = old
	r.engine = &lifecycleEngine{hook: r.hook}
	users, err := old.ResolveUsersByInbound()
	must(t, err)
	must(t, r.users.ApplyEngineByInbound(r.engine, users))
	bad := old
	bad.Nodes = slices.Clone(old.Nodes)
	bad.Nodes[0].UserIDs = []int{1}
	bad.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
	if err = r.applyHot(t.Context(), bad); err == nil {
		t.Fatal("accepted unsupported live chain")
	}
	bad.TopologyRev++
	must(t, r.applyHot(t.Context(), bad))
	good, err := r.slots.LastGood()
	must(t, err)
	if good.TopologyRev != old.TopologyRev || len(good.Nodes[0].ChainLinks) != 0 || r.users.IsActive("revoke") || !r.users.IsActive("sample") {
		t.Fatal(good.Nodes)
	}
}

func TestStaticFrontRejectsUserChains(t *testing.T) {
	for _, driver := range []string{"mita", "hysteria"} {
		c := testOptions(t, driver)
		c.attach = true
		r, err := newV2(t.Context(), c)
		must(t, err)
		v := companionTopology()
		n := &v.Nodes[0]
		n.OutboundRef = "ss"
		if driver == "mita" {
			n.NodeType = "mieru"
			n.Mieru = &panelapi.MieruConfig{PortBindings: []panelapi.MieruPortBinding{{Port: 443, Protocol: "TCP"}}}
		} else {
			n.NodeType = "hysteria"
			n.Hysteria = &panelapi.HysteriaConfig{Version: 2, ServerName: "example.org"}
			r.cfg.cert, r.cfg.key = "cert.pem", "key.pem"
		}
		var plan routingPlan
		_, err = r.render(t.Context(), v, &plan)
		must(t, err)
		if !useProxy(c, v) || len(plan.children) != 2 || dynamicUsers(c) {
			t.Fatal("default route bypassed", driver)
		}
		n.ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
		if _, err = r.render(t.Context(), v, &routingPlan{}); err == nil || !strings.Contains(err.Error(), "chain_links") {
			t.Fatal(driver, err)
		}
		if driver == "mita" {
			r.cfg.egress.AllowDynamicUsers = true
			_, err = r.render(t.Context(), v, &routingPlan{})
			must(t, err)
		}
	}
}

func TestManagedHysteriaAllowsUserChainsAndBilling(t *testing.T) {
	c := testOptions(t, "hysteria")
	c.attach = false
	c.cert, c.key = "cert.pem", "key.pem"
	r, err := newV2(t.Context(), c)
	must(t, err)
	v := companionTopology()
	n := &v.Nodes[0]
	n.NodeType = "hysteria"
	n.Tag = "ssh-41-in" // lifecycleEngine's fixed stats tag
	n.OutboundRef = "main"
	n.ExtraOutbounds = []string{"ss"}
	n.ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
	n.Hysteria = &panelapi.HysteriaConfig{Version: 2, ServerName: "example.org"}
	var plan routingPlan
	_, err = r.render(t.Context(), v, &plan)
	must(t, err)

	// Non-direct default with extra outbounds automatically pre-wires "direct" (rt_0) for hot chain links.
	routes, routeUsers, defID := hysteriaChainRoutes(v, *n)
	if defID != 20 || len(routes) != 2 || routes[0].OutboundID != 0 || routes[1].OutboundID != 21 || routeUsers["rt_21"] != "ss" || routeUsers["rt_0"] != "direct" {
		t.Fatalf("unexpected hysteriaChainRoutes: routes=%+v users=%+v def=%d", routes, routeUsers, defID)
	}

	eng := &lifecycleEngine{hook: r.hook}
	r.active = v
	r.engine = eng
	r.engines = []engineSlot{{
		driver:      c.driver,
		nodes:       v.Nodes,
		engine:      eng,
		routeChains: true,
		wiredRefs:   map[string]bool{"main": true, "ss": true, "direct": true},
	}}
	by, err := v.ResolveUsersByInbound()
	must(t, err)
	must(t, r.users.ApplyEngineByInbound(nil, by))
	// Simulate tagged metrics written by hysteria adapter:
	// - default outbound 20 -> ssh-41-in@20
	// - chain outbound 21 -> ssh-41-in@21
	// - free direct chain -> ssh-41-in (must NOT be rewritten to @20; lifecycleEngine adds +7)
	r.hook.Storage("ssh-41-in@20", "1").UpCounter.Add(10)
	r.hook.Storage("ssh-41-in@21", "1").DownCounter.Add(25)
	r.hook.Storage("ssh-41-in", "1").UpCounter.Add(3)
	must(t, r.sample(t.Context(), false))
	p := r.box.State.Pending
	if len(p) != 3 || p["hysteria:41@20"][1] != [2]int64{10, 0} || p["hysteria:41@21"][1] != [2]int64{0, 25} || p["hysteria:41"][1] != [2]int64{10, 0} {
		t.Fatalf("unexpected pending billing: %+v", p)
	}
}

func TestHysteriaHotChainRejectsUnwiredAndPreservesBilling(t *testing.T) {
	c := testOptions(t, "hysteria")
	c.attach = false
	c.cert, c.key = "cert.pem", "key.pem"
	r, err := newV2(t.Context(), c)
	must(t, err)

	base := companionTopology()
	base.Outbounds["direct"] = panelapi.OutboundSpec{ID: 0, Type: "direct"}
	base.Users = append(base.Users, panelapi.User{ID: 2, UUID: "revoke"})
	base.Nodes[0].NodeType = "hysteria"
	base.Nodes[0].Tag = "ssh-41-in"
	base.Nodes[0].OutboundRef = "main"
	base.Nodes[0].ExtraOutbounds = nil
	base.Nodes[0].UserIDs = []int{1, 2}
	base.Nodes[0].Hysteria = &panelapi.HysteriaConfig{Version: 2, ServerName: "example.org"}
	must(t, r.slots.WriteCandidate(base))
	must(t, r.slots.PromoteCandidate())

	eng := &lifecycleEngine{hook: r.hook}
	r.active = base
	r.engine = eng
	r.engines = []engineSlot{{driver: c.driver, nodes: base.Nodes, engine: eng, routeChains: false}}
	by, err := base.ResolveUsersByInbound()
	must(t, err)
	must(t, r.users.ApplyEngineByInbound(eng, by))

	// Same topology hot-adding an unwired "direct" link must be rejected.
	hotBad := base
	hotBad.UsersRev = "u2"
	hotBad.Nodes = slices.Clone(base.Nodes)
	hotBad.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "direct"}}
	if err := r.applyHot(t.Context(), hotBad); err == nil {
		t.Fatal("expected unwired hot hysteria chain_link to be rejected")
	}

	// Because slot.routeChains is false, untagged traffic must still bill under default @20.
	must(t, r.sample(t.Context(), false))
	if p := r.box.State.Pending; len(p) != 1 || p["hysteria:41@20"][1] != [2]int64{7, 0} {
		t.Fatalf("unwired slot billing flipped: %+v", p)
	}

	// Failed-revision fallback (newer TopologyRev) strips unwired chain links while revoking removed users.
	hotBad.TopologyRev++
	hotBad.Nodes[0].UserIDs = []int{1}
	must(t, r.applyHot(t.Context(), hotBad))
	if len(r.active.Nodes[0].ChainLinks) != 0 || r.users.IsActive("revoke") || !r.users.IsActive("sample") {
		t.Fatalf("fallback failed to strip unwired link or revoke user: %+v", r.active.Nodes[0])
	}

	// A ChainLink matching the node's own default OutboundRef must NOT trigger routeChains or auto-wire "direct".
	sameDef := base
	sameDef.Nodes = slices.Clone(base.Nodes)
	sameDef.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "main"}}
	if routes, _, _ := hysteriaChainRoutes(sameDef, sameDef.Nodes[0]); len(routes) != 0 {
		t.Fatalf("same-default ChainLink unexpectedly enabled routeChains: %+v", routes)
	}
}
