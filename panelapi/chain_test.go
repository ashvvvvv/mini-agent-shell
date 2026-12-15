package panelapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChainUUID(t *testing.T) {
	const base = "ABCDEF01-1234-4567-89AB-001122334455"
	const expected = "119ef21b-5f56-8f02-aa5b-800174958092"
	for _, s := range []string{base, "  " + strings.ToLower(base) + "\t"} {
		if got := ChainUUID(s, 12345678901); got != expected {
			t.Fatalf("got %s", got)
		}
	}
	if ChainUUID(base, 2) == expected || ChainUUID("", 1) != "" || ChainUUID(base, 0) != base || ChainUUID(base, -1) != base {
		t.Fatal("invalid fallback or collision")
	}
}

func TestChainWireAndValidation(t *testing.T) {
	const wire = `{"schema_version":2,"topology_rev":5,"outbounds":{"main":{"type":"socks","id":12,"server":"x","server_port":1080},"extra":{"type":"vless","id":9000000001,"server":"y","server_port":443,"uuid":"up","flow":"vision","network":"tcp","security":"reality","public_key":"pub","short_id":"ab","server_name":"domain"}},"users":[{"id":8,"uuid":"base","password":"custom"},{"id":9,"uuid":"other"}],"nodes":[{"node_id":"5","node_type":"ssh","outbound_ref":"main","extra_outbounds":["extra","direct"],"chain_links":[{"user_id":8,"outbound_ref":"extra"},{"user_id":8,"outbound_ref":"main"}],"relay_uuid":"landing","user_ids":[8]}]}`
	var v SyncResponse
	requireOK(t, json.Unmarshal([]byte(wire), &v))
	by, err := v.ResolveUsersByInbound()
	requireOK(t, err)
	users := by["ssh-5-in"]
	if len(users) != 4 || users[0].ID != 8 || users[0].OutboundID != 12 || users[0].Password != "custom" || users[1].UUID != ChainUUID("base", 9000000001) || users[2].UUID != ChainUUID("base", 12) || users[3].Password != "landing" || users[3].Identity() != "__relay__" {
		t.Fatal(users)
	}
	if ob := v.Outbounds["extra"]; ob.UUID != "up" || ob.ServerName != "domain" || ob.PublicKey != "pub" || ob.ShortID != "ab" || ob.Flow != "vision" {
		t.Fatal(ob)
	}
	ids := map[int]bool{}
	for _, u := range users {
		if ids[u.ID] || u.ID == 0 || u.ID < 0 && u.UUID != u.Password {
			t.Fatal(u)
		}
		ids[u.ID] = true
	}
	slices.Reverse(v.Nodes[0].ChainLinks)
	reordered, err := v.ResolveUsersByInbound()
	requireOK(t, err)
	if reordered["ssh-5-in"][1].ID != users[2].ID {
		t.Fatal("unstable engine IDs")
	}
	v.Nodes[0].ChainLinks[0].OutboundRef = "direct"
	requireOK(t, v.Validate())
	v.Outbounds["direct"] = OutboundSpec{ID: 17, Type: "direct"}
	free, err := v.ResolveUsersByInbound()
	requireOK(t, err)
	if u := free["ssh-5-in"][1]; u.UUID != ChainUUID("base", 17) || u.OutboundID != 0 || u.OutboundRef != "direct" {
		t.Fatal(u)
	}
	for _, bad := range []func(*SyncNode){
		func(n *SyncNode) { n.ExtraOutbounds = append(n.ExtraOutbounds, "missing") },
		func(n *SyncNode) { n.ChainLinks[0].UserID = 9 },
		func(n *SyncNode) { n.ExtraOutbounds = nil },
		func(n *SyncNode) { n.ChainLinks[1].OutboundRef = "absent" },
	} {
		var invalid SyncResponse
		requireOK(t, json.Unmarshal([]byte(wire), &invalid))
		bad(&invalid.Nodes[0])
		if invalid.Validate() == nil {
			t.Fatal("accepted bad chain", invalid.Nodes[0])
		}
	}
}

func TestOutboundPendingFreezeAndHandoff(t *testing.T) {
	o := testOutbox(t, "")
	requireOK(t, o.SetPanelGeneration("gen"))
	active := map[string]struct{}{"vless:7": {}, "vless:71": {}}
	pending := PendingTraffic{"vless:7": {2: {3, 4}}, "vless:7@9876543210": {2: {5, 6}}, "vless:71@22": {2: {8, 9}}}
	requireOK(t, o.Checkpoint(4, pending, nil, time.Now(), false))
	o = testOutbox(t, o.Path)
	if len(o.State.Pending) != 3 || o.HasForeignOrOldHandoffItems(active, 4) || !o.HasForeignOrOldHandoffItems(active, 5) {
		t.Fatal(o.State.Pending)
	}
	requireOK(t, o.Freeze())
	o = testOutbox(t, o.Path)
	batch := o.State.Inflight
	if batch == nil || !slices.Equal(batch.NodeKeys, []string{"vless:7", "vless:71"}) || o.HasForeignOrOldHandoffItems(active, 4) || !o.HasForeignOrOldHandoffItems(active, 5) {
		t.Fatal(batch)
	}
	var p TrafficV2Payload
	requireOK(t, json.Unmarshal(batch.RawPayload, &p))
	if len(p.Items) != 3 || p.Items[0].ItemKey != "71@22:2" || p.Items[1].ItemKey != "7:2" || p.Items[1].OutboundID != 0 || p.Items[2].ItemKey != "7@9876543210:2" || p.Items[2].OutboundID != 9876543210 || p.Items[2].U != 5 {
		t.Fatal(p.Items)
	}
	delete(active, "vless:7")
	if !o.HasForeignOrOldHandoffItems(active, 4) {
		t.Fatal("missing foreign node")
	}
	for _, bad := range []string{"vless:7@", "vless:7@0", "vless:7@-1", "vless:7@2@3", "vless:7@9223372036854775808"} {
		s := freshState("test")
		s.Pending[bad] = map[int][2]int64{2: {1, 2}}
		if s.valid() {
			t.Errorf("accepted %s", bad)
		}
	}
}
