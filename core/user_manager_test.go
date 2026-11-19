package core

import (
	"testing"

	"mini-agent-shell/panelapi"
)

func TestUserChangesIgnoresSpeedLimitOnlyChange(t *testing.T) {
	old := map[int]panelapi.User{
		1: {ID: 1, UUID: "u1", Password: "u1", Name: "1", SpeedLimit: 10},
		2: {ID: 2, UUID: "u2", Password: "u2", Name: "2", SpeedLimit: 20},
	}
	next := []panelapi.User{
		{ID: 1, UUID: "u1", Password: "u1", Name: "1", SpeedLimit: 50}, // speed limit changed only
		{ID: 2, UUID: "u2-new", Password: "u2-new", Name: "2", SpeedLimit: 20},
		{ID: 3, UUID: "u3", Password: "u3", Name: "3", SpeedLimit: 30},
	}
	removed, added := UserChanges(old, next)
	if len(removed) != 1 || removed[0].ID != 2 {
		t.Fatalf("unexpected removed: %#v", removed)
	}
	if len(added) != 2 {
		t.Fatalf("unexpected added: %#v", added)
	}
}

func TestUserManagerDirectionalLimitersAndLiveRateUpdate(t *testing.T) {
	m := NewUserManager(100)
	err := m.ApplyEngine(nil, []panelapi.User{
		{ID: 7, UUID: "uuid-7", SpeedLimit: 0},
	})
	if err != nil {
		t.Fatalf("ApplyEngine: %v", err)
	}
	if got := m.Resolve("uuid-7"); got != "7" {
		t.Fatalf("Resolve(uuid-7) = %q, want 7", got)
	}
	if got := m.Resolve("7"); got != "7" {
		t.Fatalf("Resolve(7) = %q, want 7", got)
	}
	nodeRx, nodeTx, userRx, userTx := m.DirectionalLimiters("7")
	if nodeRx == nil || nodeTx == nil || nodeRx == nodeTx {
		t.Fatal("expected distinct non-nil node rx/tx limiters")
	}
	if userRx == nil || userTx == nil || userRx == userTx {
		t.Fatal("expected distinct non-nil user rx/tx limiters even when initial SpeedLimit is 0")
	}

	// Update speed limit for user 7; pointers must stay identical.
	err = m.ApplyEngine(nil, []panelapi.User{
		{ID: 7, UUID: "uuid-7", SpeedLimit: 20},
	})
	if err != nil {
		t.Fatalf("ApplyEngine update: %v", err)
	}
	_, _, userRx2, userTx2 := m.DirectionalLimiters("7")
	if userRx != userRx2 || userTx != userTx2 {
		t.Fatal("limiter pointers changed across speed limit update")
	}
	if userRx2.Rate() != MbpsToBytes(20) {
		t.Fatalf("userRx rate = %d, want %d", userRx2.Rate(), MbpsToBytes(20))
	}
}
