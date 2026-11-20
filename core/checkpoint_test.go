package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mini-agent-shell/panelapi"
)

type flakyPanel struct {
	failPush    bool
	pushEntered chan struct{}
	pushGate    chan struct{}
	pushed      []map[string]map[string][2]int64
}

func (f *flakyPanel) FetchUsers(context.Context) ([]panelapi.User, error) {
	return []panelapi.User{{ID: 301, UUID: "uuid-301"}}, nil
}

func (f *flakyPanel) PushTraffic(_ context.Context, delta map[string]map[string][2]int64) (map[string]bool, error) {
	if f.pushEntered != nil {
		select {
		case f.pushEntered <- struct{}{}:
		default:
		}
	}
	if f.pushGate != nil {
		<-f.pushGate
	}
	if f.failPush {
		return nil, errors.New("panel offline 503")
	}
	cp := make(map[string]map[string][2]int64, len(delta))
	for tag, users := range delta {
		cp[tag] = make(map[string][2]int64, len(users))
		for u, v := range users {
			cp[tag][u] = v
		}
	}
	f.pushed = append(f.pushed, cp)
	return nil, nil
}

// TestTrafficCheckpointSurvivesPanelOutageAndProcessCrash verifies R-02:
// traffic accumulated while the panel is unreachable is persisted to disk,
// survives a cold restart of the shell process, is delivered once the panel
// recovers, and clears the checkpoint afterward so it is not re-billed.
func TestTrafficCheckpointSurvivesPanelOutageAndProcessCrash(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	panel := &flakyPanel{failPush: true}

	// Process #1: accumulate 500 MB while panel is offline.
	cp1 := NewTrafficCheckpoint(statePath)
	hook1 := NewTrafficHook(NewUserManager(0))
	st := hook1.Storage("hy2-in", "301")
	st.UpCounter.Add(100 << 20)
	st.DownCounter.Add(400 << 20)

	syncer1 := &panelapi.Syncer{
		Panel:          panel,
		Snapshot:       hook1.SnapshotDelta,
		Commit:         hook1.CommitSnapshot,
		PersistPending: cp1.Save,
	}
	syncer1.FinalFlush(context.Background())
	if len(panel.pushed) != 0 {
		t.Fatalf("expected 0 pushes while panel offline, got %d", len(panel.pushed))
	}

	// Simulate sudden process crash: discard hook1 / cp1 / syncer1 completely!
	// Process #2: cold restart from statePath after panel recovers.
	panel.failPush = false
	cp2 := NewTrafficCheckpoint(statePath)
	hook2 := NewTrafficHook(NewUserManager(0))
	restored, err := cp2.Load(hook2)
	if err != nil {
		t.Fatalf("Load checkpoint: %v", err)
	}
	if restored != 1 {
		t.Fatalf("restored entries = %d, want 1", restored)
	}

	syncer2 := &panelapi.Syncer{
		Panel:          panel,
		Snapshot:       hook2.SnapshotDelta,
		Commit:         hook2.CommitSnapshot,
		PersistPending: cp2.Save,
	}
	syncer2.FinalFlush(context.Background())

	if len(panel.pushed) != 1 {
		t.Fatalf("expected 1 recovered push, got %d", len(panel.pushed))
	}
	got := panel.pushed[0]["hy2-in"]["301"]
	if got != [2]int64{100 << 20, 400 << 20} {
		t.Fatalf("recovered traffic = %v, want [%d %d]", got, int64(100<<20), int64(400<<20))
	}

	// Process #3: restart again after successful commit -> checkpoint must be empty (no double-billing!).
	cp3 := NewTrafficCheckpoint(statePath)
	hook3 := NewTrafficHook(NewUserManager(0))
	restored3, err := cp3.Load(hook3)
	if err != nil {
		t.Fatalf("Load cleared checkpoint: %v", err)
	}
	if restored3 != 0 || len(hook3.SnapshotDelta()) != 0 {
		t.Fatalf("expected 0 pending bytes after committed push, got restored=%d delta=%v", restored3, hook3.SnapshotDelta())
	}
}

// TestCheckpointConcurrentPeriodicSaveCannotOverwriteCommittedState verifies H-02:
// periodic SavePending() is serialized with Syncer.flush() under flushMu so it
// can never capture a stale pre-commit snapshot and overwrite the newer empty
// checkpoint written after PushTraffic + Commit succeeds.
func TestCheckpointConcurrentPeriodicSaveCannotOverwriteCommittedState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	panel := &flakyPanel{
		pushEntered: entered,
		pushGate:    gate,
	}

	cp := NewTrafficCheckpoint(statePath)
	hook := NewTrafficHook(NewUserManager(0))
	st := hook.Storage("vless-in", "301")
	st.UpCounter.Add(200 << 20)
	st.DownCounter.Add(300 << 20)

	syncer := &panelapi.Syncer{
		Panel:          panel,
		Snapshot:       hook.SnapshotDelta,
		Commit:         hook.CommitSnapshot,
		PersistPending: cp.Save,
	}

	flushDone := make(chan struct{})
	go func() {
		syncer.FinalFlush(context.Background())
		close(flushDone)
	}()

	// Wait until FinalFlush is mid-flight inside PushTraffic.
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PushTraffic")
	}

	// Trigger concurrent periodic SavePending() while PushTraffic is in flight.
	saveDone := make(chan struct{})
	go func() {
		syncer.SavePending()
		close(saveDone)
	}()

	// SavePending MUST block on flushMu until FinalFlush finishes committing.
	select {
	case <-saveDone:
		t.Fatal("H-02 VIOLATION: SavePending returned while PushTraffic/Commit was still in flight")
	case <-time.After(40 * time.Millisecond):
	}

	close(gate)
	<-flushDone
	<-saveDone

	// Cold restart from statePath MUST see 0 pending bytes (no stale 500 MB overwrite!).
	cpReload := NewTrafficCheckpoint(statePath)
	hookReload := NewTrafficHook(NewUserManager(0))
	restored, err := cpReload.Load(hookReload)
	if err != nil {
		t.Fatalf("Load after concurrent flush+save: %v", err)
	}
	if restored != 0 || len(hookReload.SnapshotDelta()) != 0 {
		t.Fatalf("H-02 VIOLATION: stale snapshot overwrote committed checkpoint: restored=%d delta=%v", restored, hookReload.SnapshotDelta())
	}

	// Corrupt checkpoint file must be preserved as .corrupt on Load failure.
	if err := os.WriteFile(statePath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTrafficCheckpoint(statePath).Load(NewTrafficHook(NewUserManager(0))); err == nil {
		t.Fatal("expected error loading corrupted checkpoint")
	}
	if _, err := os.Stat(statePath + ".corrupt"); err != nil {
		t.Fatalf("expected corrupted checkpoint backup at %s.corrupt: %v", statePath, err)
	}
}
