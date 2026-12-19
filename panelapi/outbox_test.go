package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

type testLedger struct {
	pushes                    []TrafficV2Payload
	bytes                     [][]byte
	recoveries                []TrafficRecoverRequest
	fail                      error
	dropReceipt, dropRecovery bool
	applied                   map[string]TrafficV2Response
}

func (a *testLedger) PushTrafficRaw(_ context.Context, epoch string, seq int64, b []byte) (TrafficV2Response, error) {
	var p TrafficV2Payload
	if err := json.Unmarshal(b, &p); err != nil {
		return TrafficV2Response{}, err
	}
	a.pushes = append(a.pushes, p)
	a.bytes = append(a.bytes, bytes.Clone(b))
	if a.fail != nil {
		err := a.fail
		a.fail = nil
		return TrafficV2Response{}, err
	}
	if a.applied == nil {
		a.applied = map[string]TrafficV2Response{}
	}
	k := epoch + ":" + decimal(seq)
	if receipt, ok := a.applied[k]; ok {
		receipt.Duplicate = true
		receipt.Applied = false
		return receipt, nil
	}
	result := TrafficResult{AcceptedCount: 1, AcceptedRawU: p.Items[0].U, AcceptedRawD: p.Items[0].D, Rejected: []RejectedItem{{"22:5", 22, 5, "gone"}}}
	out := TrafficV2Response{Applied: true, Epoch: epoch, Seq: seq, PanelGeneration: "gen", BillingContextID: "test-bill", Result: result}
	a.applied[k] = out
	if a.dropReceipt {
		a.dropReceipt = false
		return TrafficV2Response{}, io.ErrUnexpectedEOF
	}
	return out, nil
}
func (a *testLedger) RecoverTraffic(_ context.Context, r TrafficRecoverRequest) (TrafficRecoverResponse, error) {
	a.recoveries = append(a.recoveries, r)
	if a.dropRecovery {
		a.dropRecovery = false
		return TrafficRecoverResponse{}, io.EOF
	}
	return TrafficRecoverResponse{RecoveryID: r.RecoveryID, NewEpoch: r.NewEpoch}, nil
}
func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func testOutbox(t *testing.T, path string) *Outbox {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "state.json")
	}
	o, err := OpenOutbox(path, "test")
	requireOK(t, err)
	return o
}
func accumulate(t *testing.T, o *Outbox, rev int64) {
	t.Helper()
	requireOK(t, o.Checkpoint(rev, PendingTraffic{"vless:21": {1: {2, 3}}, "hysteria:22": {5: {0, 6}}}, map[string]TrackerBaseline{"xray": {PID: 1, StartTime: 2, Last: map[string][2]int64{"x": {9, 10}}}}, time.Now(), false))
}

var okLedger = SyncMeta{PanelGeneration: "gen", LedgerRecoveryStatus: "ok"}

func TestP301P302LostReceiptRestart(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{dropReceipt: true}
	accumulate(t, o, 14)
	if err := o.FlushAndReconcile(t.Context(), a, okLedger); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	first := o.State.Inflight
	if first == nil || !bytes.Equal(first.RawPayload, a.bytes[0]) || first.PayloadHash != payloadHash(a.bytes[0]) {
		t.Fatal("inflight was not frozen")
	}
	p := a.pushes[0]
	if p.Items[0].ItemKey != "21:1" || p.Items[1].ItemKey != "22:5" {
		t.Fatal(p.Items)
	}
	slices.Reverse(p.Items)
	raw, h, err := FreezeTrafficV2Payload(p)
	requireOK(t, err)
	if !bytes.Equal(raw, a.bytes[0]) || h != first.PayloadHash || p.Items[0].ItemKey != "22:5" {
		t.Fatal("unstable ordering or mutated input")
	}
	o = testOutbox(t, o.Path)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if len(a.applied) != 1 || !bytes.Equal(a.bytes[0], a.bytes[1]) || o.State.LastAckedHash != h || o.State.Inflight != nil {
		t.Fatal("retry rebilled or diverged")
	}
	entries, gaps, err := o.Ring.LookupRange(o.State.Epoch, 1, 1)
	requireOK(t, err)
	if len(gaps) != 0 || len(entries) != 1 || entries[0].OriginalResult.Rejected[0].Reason != "gone" || entries[0].BillingContextID != "test-bill" {
		t.Fatal(entries, gaps)
	}
}
func TestP303ConflictQuarantinesAll(t *testing.T) {
	o := testOutbox(t, "")
	requireOK(t, o.SetPanelGeneration("gen"))
	accumulate(t, o, 7)
	requireOK(t, o.Freeze())
	accumulate(t, o, 7)
	old := o.State.Epoch
	resets := 0
	o.OnConflictReset = func() { resets++ }
	a := &testLedger{fail: &TrafficAPIError{Code: "cursor_conflict", LastSeq: 7, EpochStatus: "sealed"}}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	if o.State.Epoch == old || o.State.NextSeq != 1 || len(o.State.SealedEpochs) != 0 || o.State.Inflight != nil || len(o.State.Pending) != 0 || len(o.State.TrackerBaselines) != 0 || resets != 1 || len(a.pushes) != 1 {
		t.Fatal("old history escaped isolation")
	}
	files, _ := filepath.Glob(o.Path + ".quarantine.*.json")
	if len(files) != 1 {
		t.Fatal(files)
	}
	b, err := os.ReadFile(files[0])
	requireOK(t, err)
	var evidence struct {
		OutboxState
		ID       string            `json:"quarantine_id"`
		Reason   string            `json:"reason"`
		Conflict *conflictEvidence `json:"conflict"`
	}
	requireOK(t, json.Unmarshal(b, &evidence))
	if evidence.Epoch != old || evidence.Inflight == nil || len(evidence.Pending) != 2 || evidence.TrackerBaselines["xray"].Last["x"][0] != 9 || evidence.ID == "" || evidence.Reason != "cursor_conflict" || evidence.Conflict == nil || evidence.Conflict.CommittedSeq != 7 || evidence.Conflict.EpochStatus != "sealed" {
		t.Fatal("incomplete conflict evidence")
	}
	requireOK(t, o.Checkpoint(8, PendingTraffic{"vless:21": {2: {8, 1}}}, nil, time.Now(), false))
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	if len(a.pushes) != 2 || a.pushes[1].Epoch == old || len(a.pushes[1].Items) != 1 || a.pushes[1].Items[0].UserID != 2 {
		t.Fatal(a.pushes)
	}
}
func TestP304ToP306IdleActiveAndSealedReplay(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	for range 3 {
		accumulate(t, o, 2)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	}
	before, _ := os.ReadFile(o.Ring.Path)
	old := o.State.Epoch
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerCommittedSeq: 1, LedgerRecoveryStatus: "replay_required", PanelGeneration: "restored"}))
	if len(a.pushes) != 5 || a.pushes[3].Seq != 2 || a.pushes[4].Seq != 3 || a.pushes[3].Mode != "recovery_replay" || a.pushes[4].PanelGeneration != "restored" {
		t.Fatal(a.pushes)
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "restored"}))
	o = testOutbox(t, o.Path)
	if o.SealedSummary() != old+":3" {
		t.Fatal(o.SealedSummary())
	}
	active := o.State.Epoch
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{PanelGeneration: "restored2", LedgerRecoveryStatus: "sealed_mismatch", LedgerMissingEpochs: old + ":1..3"}))
	after, _ := os.ReadFile(o.Ring.Path)
	if !bytes.Equal(before, after) || o.State.Epoch != active || len(a.pushes) != 8 || a.pushes[5].Epoch != old || a.pushes[5].Mode != "recovery_replay" || o.State.LastAckedSeq != 0 {
		t.Fatal("rewrote original evidence or advanced sealed traffic")
	}
}
func TestP307RingFsyncOrderingAndRepair(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	accumulate(t, o, 2)
	path := o.Ring.Path
	o.Ring.Path = t.TempDir()
	if o.FlushAndReconcile(t.Context(), a, okLedger) == nil || o.State.Inflight == nil || o.State.LastAckedSeq != 0 {
		t.Fatal("advanced through failed append")
	}
	o.Ring.Path = path
	f := o.State.Inflight
	// Simulate a crash after the durable append and before the state rename.
	entry := AckedEntry{Epoch: o.State.Epoch, Seq: 1, RawPayload: f.RawPayload, PayloadHash: f.PayloadHash, PanelGeneration: "gen", AckedAt: time.Now().Add(-73 * time.Hour)}
	requireOK(t, o.Ring.Append(entry))
	requireOK(t, o.Ring.Append(entry))
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	requireOK(t, err)
	_, err = file.WriteString("{\"seq\":")
	requireOK(t, err)
	requireOK(t, file.Close())
	o = testOutbox(t, o.Path)
	b, _ := os.ReadFile(path)
	if bytes.Count(b, []byte("\n")) != 1 || o.State.Inflight != nil || o.State.LastAckedSeq != 1 {
		t.Fatal("did not finish interrupted commit")
	}
	accumulate(t, o, 2)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	requireOK(t, o.Compact(time.Now()))
	es, g, err := o.Ring.LookupRange(o.State.Epoch, 1, 4)
	requireOK(t, err)
	if len(es) != 1 || es[0].Seq != 2 || !slices.Equal(g, []SeqRange{{1, 1}, {3, 4}}) {
		t.Fatal(g, es)
	}
}
func TestP308PartialGapRecoveryStableAcrossRestart(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	for range 3 {
		accumulate(t, o, 3)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	}
	old := o.State.Epoch
	es, _, err := o.Ring.LookupRange(old, 3, 3)
	requireOK(t, err)
	requireOK(t, os.Remove(o.Ring.Path))
	requireOK(t, o.Ring.Append(es[0]))
	accumulate(t, o, 3)
	a.fail = &TrafficAPIError{Code: "seq_gap", ExpectedSeq: 2, PanelGeneration: "recovered"}
	a.dropRecovery = true
	if err := o.FlushAndReconcile(t.Context(), a, okLedger); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if o.State.Inflight == nil || o.State.PendingRecovery == nil {
		t.Fatal("recovery not saved")
	}
	r := a.recoveries[0]
	if r.Inflight.OldSeq != 4 || r.Inflight.PayloadHash != o.State.Inflight.PayloadHash || !slices.Equal(r.RecoverableSeqs, []int64{3}) || !slices.Equal(r.UnrecoverableRanges, []SeqRange{{2, 2}}) {
		t.Fatal(r)
	}
	accumulate(t, o, 4)
	o = testOutbox(t, o.Path)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if !reflect.DeepEqual(a.recoveries[0], a.recoveries[1]) || o.State.PendingRecovery != nil || o.State.Epoch != r.NewEpoch || o.State.LastAckedSeq != 2 || len(a.pushes) != 6 || a.pushes[4].Seq != 1 || a.pushes[4].Epoch != r.NewEpoch || !reflect.DeepEqual(a.pushes[4].Items, a.pushes[3].Items) || a.pushes[5].TopologyRev != 4 {
		t.Fatal("unstable migration", a.pushes)
	}
}

func TestP310P311RevisionRequiresReconciliation(t *testing.T) {
	o := testOutbox(t, "")
	requireOK(t, o.SetPanelGeneration("gen"))
	a := &testLedger{}
	active := map[string]struct{}{"vless:21": {}, "hysteria:22": {}}
	accumulate(t, o, 2)
	if !o.HasForeignOrOldHandoffItems(active, 3) || !o.HasForeignOrOldHandoffItems(nil, 2) {
		t.Fatal("undetected handoff")
	}
	requireOK(t, o.Freeze())
	if !o.HasForeignOrOldHandoffItems(active, 3) {
		t.Fatal("inflight handoff")
	}
	requireOK(t, o.AdvanceRevision(active, 3, 3))
	if o.State.AckedTopologyRev != 0 {
		t.Fatal("advanced before push")
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	requireOK(t, o.AdvanceRevision(active, 3, 4))
	if o.State.AckedTopologyRev != 0 {
		t.Fatal("unissued revision")
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "replay_required", PanelGeneration: "new"}))
	requireOK(t, o.AdvanceRevision(active, 3, 3))
	if o.State.AckedTopologyRev != 0 {
		t.Fatal("advanced without confirming replay")
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "ok", LedgerCommittedSeq: 1, LedgerCommittedHash: o.State.LastAckedHash, PanelGeneration: "new"}))
	requireOK(t, o.AdvanceRevision(active, 3, 3))
	requireOK(t, o.AdvanceRevision(active, 1, 1))
	if testOutbox(t, o.Path).State.AckedTopologyRev != 3 {
		t.Fatal("revision not monotonic or durable")
	}
}
func TestP312P313SlotsAndCappedRetries(t *testing.T) {
	s := NewTopologySlotStore(t.TempDir())
	v := SyncResponse{SchemaVersion: 2, TopologyRev: 1, TopologyDigest: "first", Nodes: []SyncNode{}}
	requireOK(t, s.WriteCandidate(v))
	requireOK(t, s.PromoteCandidate())
	v.TopologyRev = 2
	v.TopologyDigest = "second"
	for i, d := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute} {
		requireOK(t, s.WriteCandidate(v))
		requireOK(t, s.RejectCandidate("failed"))
		v.UsersRev = "changed"
		v.Agent.NodeRateMbps++
		v.SyncInterval++
		ok, f := s.ShouldAttemptTopology(2, "second", time.Now())
		if ok || f == nil || f.FailCount != i+1 || f.NextRetryAt.Sub(f.FailedAt) != d {
			t.Fatal(f)
		}
		if ok, _ = s.ShouldAttemptTopology(2, "second", f.NextRetryAt); ok != (i < 2) {
			t.Fatal("retry cap")
		}
		good, err := s.LastGood()
		if err != nil || good.TopologyRev != 1 {
			t.Fatal("last good overwritten")
		}
	}
	if ok, _ := s.ShouldAttemptTopology(2, "third", time.Now()); !ok {
		t.Fatal("new digest locked")
	}
	requireOK(t, s.WriteCandidate(v))
	requireOK(t, s.PromoteCandidate())
	if f, err := s.Failure(); f != nil || err != nil {
		t.Fatal(f, err)
	}
}
func TestP315PoisonAndCorruptState(t *testing.T) {
	o := testOutbox(t, "")
	requireOK(t, o.SetPanelGeneration("gen"))
	accumulate(t, o, 1)
	requireOK(t, o.Freeze())
	accumulate(t, o, 2)
	a := &testLedger{fail: &TrafficAPIError{Code: "permanent_invalid", StatusCode: 422}}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	if len(a.pushes) != 2 || a.pushes[1].Seq != 1 || a.pushes[1].TopologyRev != 2 || o.State.LastAckedSeq != 1 {
		t.Fatal(a.pushes)
	}
	files, _ := filepath.Glob(o.Path + ".quarantine.*.json")
	if len(files) != 1 {
		t.Fatal(files)
	}
	old := o.State.Epoch
	requireOK(t, os.WriteFile(o.Path, []byte("{"), 0600))
	o = testOutbox(t, o.Path)
	files, _ = filepath.Glob(o.Path + ".corrupt.*")
	if o.State.Epoch == old || o.State.NextSeq != 1 || len(files) != 1 {
		t.Fatal("failed to quarantine corrupt file")
	}
}

func TestP306SealedGapWithInflightAndRecoveryReceipt(t *testing.T) {
	o := testOutbox(t, "")
	requireOK(t, o.SetPanelGeneration("gen"))
	a := &testLedger{dropRecovery: true}
	accumulate(t, o, 3)
	requireOK(t, o.Freeze())
	old := o.State.Epoch
	err := o.FlushAndReconcile(t.Context(), a, SyncMeta{PanelGeneration: "gen", LedgerRecoveryStatus: "sealed_mismatch", LedgerMissingEpochs: "prev:2..4"})
	if !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	r := o.State.PendingRecovery
	if r == nil || r.OldEpoch != "prev" || r.NewEpoch == old || r.Inflight != nil || !slices.Equal(r.UnrecoverableRanges, []SeqRange{{2, 4}}) {
		t.Fatal(r)
	}
	o = testOutbox(t, o.Path)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if o.State.Epoch != old || len(a.pushes) != 1 || a.pushes[0].Epoch != old || a.pushes[0].Seq != 1 {
		t.Fatal(o.State.Epoch, a.pushes)
	}
}
func TestSequenceGapCoveredReplaysBeforeRetry(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	for range 2 {
		accumulate(t, o, 1)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	}
	accumulate(t, o, 2)
	a.fail = &TrafficAPIError{Code: "seq_gap", ExpectedSeq: 1, PanelGeneration: "restored"}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	if len(a.bytes) != 6 || !bytes.Equal(a.bytes[2], a.bytes[5]) || a.pushes[3].Mode != "recovery_replay" || a.pushes[4].Seq != 2 || o.State.LastAckedSeq != 3 {
		t.Fatal("gap retry changed frozen payload")
	}
}

func TestP309ReplayWatermarkAndOriginalBillingEvidence(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	accumulate(t, o, 3)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	before := o.State.LastAckedHash
	entries, _, err := o.Ring.LookupRange(o.State.Epoch, 1, 1)
	requireOK(t, err)
	original := entries[0]
	a.applied[o.State.Epoch+":1"] = TrafficV2Response{Epoch: o.State.Epoch, Seq: 1, PanelGeneration: "restored", BillingContextID: "changed", Result: TrafficResult{AcceptedCount: 2, AcceptedRawU: 2, AcceptedRawD: 9}}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "replay_required", PanelGeneration: "restored"}))
	o = testOutbox(t, o.Path)
	after := payloadHash(a.bytes[1])
	if before == after || o.State.LastAckedHash != after {
		t.Fatal("incorrect replay watermark")
	}
	entries, _, err = o.Ring.LookupRange(o.State.Epoch, 1, 1)
	requireOK(t, err)
	if !reflect.DeepEqual(original, entries[0]) {
		t.Fatal("original billing evidence overwritten")
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "ok", PanelGeneration: "restored", LedgerCommittedSeq: 1, LedgerCommittedHash: after}))
	requireOK(t, o.AdvanceRevision(nil, 3, 3))
	if o.State.AckedTopologyRev != 3 {
		t.Fatal("replay never reconciled")
	}
}

func TestIncompleteRecoveryReceiptLeavesPending(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	requireOK(t, os.Remove(o.Ring.Path))
	accumulate(t, o, 1)
	requireOK(t, o.Freeze())
	url, ch := serveOnce(t, response(200, "", "{}"))
	c := NewControlPlaneClient(url, "sample", "test")
	err := o.FlushAndReconcile(t.Context(), c, SyncMeta{LedgerRecoveryStatus: "replay_required", PanelGeneration: "restored"})
	if err == nil {
		t.Fatal("empty recovery receipt released inflight")
	}
	old := o.State.Epoch
	o = testOutbox(t, o.Path)
	r := o.State.PendingRecovery
	if r == nil || r.RecoveryID != (<-ch).headers["idempotency-key"] || o.State.Inflight == nil || o.State.Epoch != old {
		t.Fatal("pending migration lost")
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if a.recoveries[0].RecoveryID != r.RecoveryID || o.State.Epoch != r.NewEpoch || o.State.LastAckedSeq != 1 {
		t.Fatal("wrong migration identity")
	}
}

func TestFreezeWaitsForPanelGenerationAndReplayZeroGap(t *testing.T) {
	o := testOutbox(t, "")
	accumulate(t, o, 2)
	requireOK(t, o.Freeze())
	if o.State.Inflight != nil || len(o.State.Pending) == 0 {
		t.Fatal("froze traffic before panel_generation was known")
	}
	requireOK(t, o.SetPanelGeneration("pg_1"))
	requireOK(t, o.Freeze())
	if o.State.Inflight == nil {
		t.Fatal("did not freeze after panel_generation was set")
	}
	a := &testLedger{}
	// xboard-go reports replay_required with committed_seq == last_acked_seq when a
	// migration or pending recovery marker is active; outbox must not fail on from > to
	// and must still push inflight while refusing to advance topology revision.
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{PanelGeneration: "pg_1", LedgerCommittedSeq: 0, LedgerRecoveryStatus: "replay_required"}))
	if len(a.pushes) != 1 || o.State.LastAckedSeq != 1 {
		t.Fatal("failed to push inflight under replay_required with committed==acked")
	}
	requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}, "hysteria:22": {}}, 2, 2))
	if o.State.AckedTopologyRev != 0 {
		t.Fatal("advanced topology revision while ledger was replay_required")
	}
}

func TestRecoveryUpdatesPanelGenerationOn409Mismatch(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	requireOK(t, os.Remove(o.Ring.Path))
	accumulate(t, o, 1)
	requireOK(t, o.Freeze())
	url, _ := serveOnce(t, response(409, "", `{"error":"panel_generation_mismatch","panel_generation":"pg_2"}`))
	c := NewControlPlaneClient(url, "sample", "test")
	err := o.FlushAndReconcile(t.Context(), c, SyncMeta{LedgerRecoveryStatus: "replay_required", PanelGeneration: "pg_1"})
	if err == nil {
		t.Fatal("expected mismatch error")
	}
	o = testOutbox(t, o.Path)
	if o.State.PendingRecovery == nil || o.State.PendingRecovery.PanelGeneration != "pg_2" || o.State.PanelGeneration != "pg_2" {
		t.Fatalf("pending recovery did not adopt panel_generation: %+v", o.State.PendingRecovery)
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if o.State.PendingRecovery != nil || a.recoveries[0].PanelGeneration != "pg_2" {
		t.Fatalf("recovery retry failed: %+v", a.recoveries)
	}
}

func TestRecoveryUpdatesPanelGenerationFromSyncHeaderFallback(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	requireOK(t, os.Remove(o.Ring.Path))
	accumulate(t, o, 1)
	requireOK(t, o.Freeze())
	// First call creates PendingRecovery with pg_1, then server returns 409 without panel_generation in body.
	url1, _ := serveOnce(t, response(503, "", ""))
	if err := o.FlushAndReconcile(t.Context(), NewControlPlaneClient(url1, "sample", "test"), SyncMeta{LedgerRecoveryStatus: "replay_required", PanelGeneration: "pg_1"}); err == nil {
		t.Fatal("expected 503 error")
	}
	url2, _ := serveOnce(t, response(409, "", `{"error":"panel_generation_mismatch"}`))
	if err := o.FlushAndReconcile(t.Context(), NewControlPlaneClient(url2, "sample", "test"), SyncMeta{PanelGeneration: "pg_3"}); err == nil {
		t.Fatal("expected 409 mismatch error")
	}
	o = testOutbox(t, o.Path)
	if o.State.PendingRecovery == nil || o.State.PendingRecovery.PanelGeneration != "pg_3" || o.State.PanelGeneration != "pg_3" {
		t.Fatalf("expected fallback generation from SyncMeta: %+v", o.State.PendingRecovery)
	}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if o.State.PendingRecovery != nil || a.recoveries[0].PanelGeneration != "pg_3" {
		t.Fatalf("recovery retry after fallback generation failed: %+v", a.recoveries)
	}
}

type quarantineRecord struct {
	OutboxState
	ID       string            `json:"quarantine_id"`
	Reason   string            `json:"reason"`
	Conflict *conflictEvidence `json:"conflict"`
}

func readQuarantineRecords(t *testing.T, outboxPath string) []quarantineRecord {
	t.Helper()
	files, err := filepath.Glob(outboxPath + ".quarantine.*.json")
	requireOK(t, err)
	records := make([]quarantineRecord, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		requireOK(t, err)
		var rec quarantineRecord
		requireOK(t, json.Unmarshal(b, &rec))
		records = append(records, rec)
	}
	return records
}

func findQuarantineByReason(records []quarantineRecord, reason string) *quarantineRecord {
	for i := range records {
		if records[i].Reason == reason {
			return &records[i]
		}
	}
	return nil
}

func assertNoCorruptFiles(t *testing.T, outboxPath string) {
	t.Helper()
	files, err := filepath.Glob(outboxPath + ".corrupt.*")
	requireOK(t, err)
	if len(files) != 0 {
		t.Fatalf("unexpected corrupt state files: %v", files)
	}
}

func TestConflictOnSealedEpochClearsHistoryAndStopsSpinning(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	resets := 0
	o.OnConflictReset = func() { resets++ }
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	old := o.State.Epoch
	// First conflict rotates the active epoch into SealedEpochs (preserving it
	// for a possible panel rollback replay on the next sync).
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
	if o.SealedSummary() != old+":1" || o.State.LastAckedSeq != 0 || o.State.NextSeq != 1 || o.State.LastAckedHash != "" || resets != 1 {
		t.Fatalf("expected active epoch in sealed history after first conflict, got %q seq=%d next=%d resets=%d", o.SealedSummary(), o.State.LastAckedSeq, o.State.NextSeq, resets)
	}
	active := o.State.Epoch
	// A second conflict matching the clean active epoch means the sealed history
	// itself conflicts; it must be cleared after writing evidence without rotating
	// the active epoch or triggering another OnConflictReset.
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen", LedgerCommittedSeq: 0, LedgerCommittedHash: ""}))
	if o.State.Epoch != active || o.State.NextSeq != 1 || o.State.LastAckedHash != "" || len(o.State.SealedEpochs) != 0 || o.SealedSummary() != "" || resets != 1 {
		t.Fatalf("expected sealed epochs cleared in place, got epoch=%q sealed=%+v resets=%d", o.State.Epoch, o.State.SealedEpochs, resets)
	}
	if !o.State.valid() {
		t.Fatal("state invalid after clearing sealed epochs")
	}
	// AdvanceRevision must remain blocked immediately after the 2nd conflict.
	requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}}, 2, 2))
	if o.State.AckedTopologyRev != 0 {
		t.Fatalf("topology revision advanced before clean ok sync: %d", o.State.AckedTopologyRev)
	}
	// Verify durable persistence on disk via OpenOutbox.
	o = testOutbox(t, o.Path)
	assertNoCorruptFiles(t, o.Path)
	if o.State.Epoch != active || len(o.State.SealedEpochs) != 0 || o.SealedSummary() != "" || o.State.NextSeq != 1 || !o.State.valid() {
		t.Fatalf("reloaded state diverged: %+v", o.State)
	}
	// Verify both quarantine JSON files contain complete audit evidence.
	records := readQuarantineRecords(t, o.Path)
	if len(records) != 2 {
		t.Fatalf("expected exactly 2 quarantine files, got %d", len(records))
	}
	activeRec := findQuarantineByReason(records, "cursor_conflict")
	sealedRec := findQuarantineByReason(records, "sealed_cursor_conflict")
	if activeRec == nil || activeRec.Epoch != old || activeRec.LastAckedSeq != 1 || activeRec.ID == "" {
		t.Fatalf("unexpected active conflict evidence: %+v", activeRec)
	}
	if sealedRec == nil || sealedRec.Epoch != active || len(sealedRec.SealedEpochs) != 1 || sealedRec.SealedEpochs[0].Epoch != old || sealedRec.SealedEpochs[0].LastSeq != 1 || sealedRec.Conflict == nil || sealedRec.Conflict.CommittedSeq != 0 {
		t.Fatalf("unexpected sealed conflict evidence: %+v", sealedRec)
	}
	// With sealed history cleared, the next clean sync reconciles immediately.
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "ok", PanelGeneration: "gen"}))
	requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}}, 2, 2))
	if o.State.AckedTopologyRev != 2 {
		t.Fatalf("expected topology revision to advance after clearing conflicting sealed epoch, got %d", o.State.AckedTopologyRev)
	}
}

func TestSealedConflictWithActiveProgressPreservesTraffic(t *testing.T) {
	t.Run("acked_active_and_pending_preserved", func(t *testing.T) {
		o := testOutbox(t, "")
		a := &testLedger{}
		resets := 0
		o.OnConflictReset = func() { resets++ }
		accumulate(t, o, 1)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
		e1 := o.State.Epoch
		// First conflict rotates E1:1 into SealedEpochs.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
		e2 := o.State.Epoch
		// Independent push tick acks E2:1 before Sync #2 arrives.
		accumulate(t, o, 2)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
		if o.State.LastAckedSeq != 1 || o.State.Epoch != e2 {
			t.Fatalf("expected E2:1 acked, got epoch=%s seq=%d", o.State.Epoch, o.State.LastAckedSeq)
		}
		h1 := o.State.LastAckedHash
		// Fresh pending traffic + baselines accumulate before Sync #2.
		accumulate(t, o, 2)
		pushesBefore := len(a.pushes)
		// Sync #2 returns conflict on E1:1 while server's active watermark matches E2:1.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
			LedgerRecoveryStatus: "conflict",
			PanelGeneration:      "gen",
			LedgerCommittedSeq:   1,
			LedgerCommittedHash:  h1,
		}))
		if o.State.Epoch != e2 || o.State.LastAckedSeq != 1 || o.State.LastAckedHash != h1 || o.State.NextSeq != 2 {
			t.Fatalf("sealed conflict unexpectedly rotated active epoch: %+v", o.State)
		}
		if len(o.State.SealedEpochs) != 0 || o.SealedSummary() != "" {
			t.Fatalf("expected sealed epochs cleared, got %+v", o.State.SealedEpochs)
		}
		if len(o.State.Pending) != 2 || o.State.PendingRev != 2 || o.State.TrackerBaselines["xray"].Last["x"][0] != 9 {
			t.Fatalf("sealed conflict dropped clean pending traffic or baselines: pending=%+v rev=%d baselines=%+v", o.State.Pending, o.State.PendingRev, o.State.TrackerBaselines)
		}
		if len(a.pushes) != pushesBefore || resets != 1 {
			t.Fatalf("unexpected push or conflict reset on sealed conflict: pushes=%d->%d resets=%d", pushesBefore, len(a.pushes), resets)
		}
		requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}, "hysteria:22": {}}, 2, 2))
		if o.State.AckedTopologyRev != 0 {
			t.Fatalf("advanced topology revision while unreconciled: %d", o.State.AckedTopologyRev)
		}
		// Inspect quarantine evidence and verify durable reload via OpenOutbox.
		records := readQuarantineRecords(t, o.Path)
		sealedRec := findQuarantineByReason(records, "sealed_cursor_conflict")
		if sealedRec == nil || sealedRec.Epoch != e2 || sealedRec.LastAckedSeq != 1 || len(sealedRec.SealedEpochs) != 1 || sealedRec.SealedEpochs[0].Epoch != e1 || sealedRec.Conflict == nil || sealedRec.Conflict.CommittedSeq != 1 || sealedRec.Conflict.CommittedHash != h1 {
			t.Fatalf("incomplete sealed conflict evidence: %+v", sealedRec)
		}
		o = testOutbox(t, o.Path)
		assertNoCorruptFiles(t, o.Path)
		if !o.State.valid() || o.State.Epoch != e2 || len(o.State.SealedEpochs) != 0 || len(o.State.Pending) != 2 || o.State.TrackerBaselines["xray"].Last["x"][0] != 9 {
			t.Fatalf("reloaded outbox lost pending state: %+v", o.State)
		}
		// Next clean sync flushes the preserved pending batch as E2:2 and reconciles.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
			LedgerRecoveryStatus: "ok",
			PanelGeneration:      "gen",
			LedgerCommittedSeq:   1,
			LedgerCommittedHash:  h1,
		}))
		if o.State.LastAckedSeq != 2 || len(a.pushes) != pushesBefore+1 || a.pushes[pushesBefore].Epoch != e2 || a.pushes[pushesBefore].Seq != 2 || len(o.State.Pending) != 0 {
			t.Fatalf("preserved pending traffic not delivered on E2: seq=%d pushes=%+v", o.State.LastAckedSeq, a.pushes)
		}
		requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}, "hysteria:22": {}}, 2, 2))
		if o.State.AckedTopologyRev != 2 {
			t.Fatalf("expected revision 2 after recovery, got %d", o.State.AckedTopologyRev)
		}
	})

	t.Run("inflight_preserved_across_sealed_conflict", func(t *testing.T) {
		o := testOutbox(t, "")
		a := &testLedger{}
		resets := 0
		o.OnConflictReset = func() { resets++ }
		accumulate(t, o, 1)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
		e1 := o.State.Epoch
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
		e2 := o.State.Epoch
		// Independent push tick freezes E2:1 and fails with 429/transient, leaving Inflight != nil.
		accumulate(t, o, 2)
		a.fail = &TrafficAPIError{StatusCode: 429, Code: "transient"}
		if err := o.FlushAndReconcile(t.Context(), a, SyncMeta{}); err == nil {
			t.Fatal("expected transient push failure")
		}
		if o.State.Inflight == nil || o.State.Inflight.Seq != 1 || o.State.LastAckedSeq != 0 {
			t.Fatalf("expected inflight E2:1 retained, got %+v", o.State)
		}
		inflightHash := o.State.Inflight.PayloadHash
		// Additional pending traffic also arrives before Sync #2.
		accumulate(t, o, 2)
		pushesBefore := len(a.pushes)
		// Sync #2 reports conflict for E1:1 while server's active watermark for E2 is still (0, "").
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
			LedgerRecoveryStatus: "conflict",
			PanelGeneration:      "gen",
			LedgerCommittedSeq:   0,
			LedgerCommittedHash:  "",
		}))
		if o.State.Epoch != e2 || o.State.Inflight == nil || o.State.Inflight.PayloadHash != inflightHash || len(o.State.Pending) != 2 || len(o.State.SealedEpochs) != 0 || resets != 1 || len(a.pushes) != pushesBefore {
			t.Fatalf("sealed conflict failed to preserve inflight/pending: state=%+v resets=%d", o.State, resets)
		}
		records := readQuarantineRecords(t, o.Path)
		sealedRec := findQuarantineByReason(records, "sealed_cursor_conflict")
		if sealedRec == nil || sealedRec.Inflight == nil || sealedRec.Inflight.PayloadHash != inflightHash || len(sealedRec.SealedEpochs) != 1 || sealedRec.SealedEpochs[0].Epoch != e1 {
			t.Fatalf("incomplete sealed conflict evidence with inflight: %+v", sealedRec)
		}
		// Reload from disk and verify both inflight and pending flush cleanly on next ok sync.
		o = testOutbox(t, o.Path)
		assertNoCorruptFiles(t, o.Path)
		if !o.State.valid() || o.State.Inflight == nil || o.State.Inflight.PayloadHash != inflightHash || len(o.State.SealedEpochs) != 0 {
			t.Fatalf("reloaded outbox corrupted inflight: %+v", o.State)
		}
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "ok", PanelGeneration: "gen"}))
		if o.State.Inflight != nil || len(o.State.Pending) != 0 || o.State.LastAckedSeq != 2 || len(a.pushes) != pushesBefore+2 || a.pushes[pushesBefore].Epoch != e2 || a.pushes[pushesBefore].Seq != 1 || a.pushes[pushesBefore+1].Seq != 2 {
			t.Fatalf("preserved inflight and pending failed to flush: seq=%d pushes=%+v", o.State.LastAckedSeq, a.pushes)
		}
	})
}

func TestActiveConflictAtZeroPreservesSealedEpochs(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	resets := 0
	o.OnConflictReset = func() { resets++ }
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	e1 := o.State.Epoch
	// First conflict moves E1:1 into SealedEpochs and opens E2 at LastAckedSeq == 0.
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
	e2 := o.State.Epoch
	accumulate(t, o, 2)
	// Server reports conflict on E2 with CommittedSeq == 2 > 0 (e.g., agent rolled back
	// to E2:0 while server already committed E2:2). Must NOT wipe healthy SealedEpochs E1:1.
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
		LedgerRecoveryStatus: "conflict",
		PanelGeneration:      "gen",
		LedgerCommittedSeq:   2,
		LedgerCommittedHash:  "server-hash-2",
	}))
	e3 := o.State.Epoch
	if e3 == e2 || e3 == e1 || o.State.LastAckedSeq != 0 || o.State.NextSeq != 1 || len(o.State.Pending) != 0 || len(o.State.TrackerBaselines) != 0 || resets != 2 {
		t.Fatalf("expected active conflict rotation on E2, got epoch=%s pending=%d resets=%d", e3, len(o.State.Pending), resets)
	}
	if len(o.State.SealedEpochs) != 1 || o.SealedSummary() != e1+":1" {
		t.Fatalf("expected E1:1 preserved without appending E2:0, got %+v summary=%q", o.State.SealedEpochs, o.SealedSummary())
	}
	records := readQuarantineRecords(t, o.Path)
	if len(records) != 2 {
		t.Fatalf("expected 2 quarantine files, got %d", len(records))
	}
	var e2Rec *quarantineRecord
	for i := range records {
		if records[i].Epoch == e2 {
			e2Rec = &records[i]
		}
	}
	if e2Rec == nil || e2Rec.Reason != "cursor_conflict" || e2Rec.Conflict == nil || e2Rec.Conflict.CommittedSeq != 2 || e2Rec.Conflict.CommittedHash != "server-hash-2" || len(e2Rec.SealedEpochs) != 1 || e2Rec.SealedEpochs[0].Epoch != e1 {
		t.Fatalf("unexpected active conflict evidence for E2: %+v", e2Rec)
	}
	// Reload from disk and verify E1:1 can still be replayed on a subsequent panel restore.
	o = testOutbox(t, o.Path)
	assertNoCorruptFiles(t, o.Path)
	if !o.State.valid() || o.State.Epoch != e3 || o.SealedSummary() != e1+":1" {
		t.Fatalf("reloaded state lost recoverable sealed epoch: %+v", o.State)
	}
	pushesBefore := len(a.pushes)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
		PanelGeneration:      "restored",
		LedgerRecoveryStatus: "sealed_mismatch",
		LedgerMissingEpochs:  e1 + ":1..1",
	}))
	if len(a.pushes) != pushesBefore+1 || a.pushes[pushesBefore].Epoch != e1 || a.pushes[pushesBefore].Mode != "recovery_replay" {
		t.Fatalf("expected preserved E1:1 to replay cleanly, got %+v", a.pushes)
	}
}

func TestActiveConflictServerAheadDoesNotAppendToSealedEpochs(t *testing.T) {
	o := testOutbox(t, "")
	a := &testLedger{}
	// Seed E0:1 into SealedEpochs via a normal rollback-style active conflict.
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
	e0 := o.State.Epoch
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
	// Ack E1:1, then receive a /sync active conflict where server is already ahead (seq 3 > 1).
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	e1 := o.State.Epoch
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
		LedgerRecoveryStatus: "conflict",
		PanelGeneration:      "gen",
		LedgerCommittedSeq:   3,
		LedgerCommittedHash:  "server-seq-3",
	}))
	if o.State.Epoch == e1 || o.SealedSummary() != e0+":1" || len(o.State.SealedEpochs) != 1 {
		t.Fatalf("server-ahead sync conflict should not append E1:1 to SealedEpochs: %+v", o.State.SealedEpochs)
	}
	// Ack E2:1, then receive a push-time cursor_conflict where server is already ahead (LastSeq 4 > 1).
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	e2 := o.State.Epoch
	accumulate(t, o, 1)
	a.fail = &TrafficAPIError{Code: "cursor_conflict", LastSeq: 4, EpochStatus: "active"}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if o.State.Epoch == e2 || o.SealedSummary() != e0+":1" || len(o.State.SealedEpochs) != 1 {
		t.Fatalf("server-ahead push conflict should not append E2:1 to SealedEpochs: %+v", o.State.SealedEpochs)
	}
	// Ack E3:1, then receive a push-time cursor_conflict where server is NOT ahead (LastSeq 1 <= 1, sealed).
	accumulate(t, o, 1)
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	e3 := o.State.Epoch
	accumulate(t, o, 1)
	a.fail = &TrafficAPIError{Code: "cursor_conflict", LastSeq: 1, EpochStatus: "sealed"}
	requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
	if o.State.Epoch == e3 || o.SealedSummary() != e3+":1,"+e0+":1" || len(o.State.SealedEpochs) != 2 {
		t.Fatalf("non-ahead push conflict should preserve E3:1 in SealedEpochs: %+v", o.State.SealedEpochs)
	}
}

func TestMultipleSealedEpochsAndActiveSealedFallbackConverges(t *testing.T) {
	t.Run("multiple_sealed_epochs_and_zero_seq_entry", func(t *testing.T) {
		o := testOutbox(t, "")
		a := &testLedger{}
		resets := 0
		o.OnConflictReset = func() { resets++ }
		// Legacy/stale LastSeq == 0 sealed entry with empty SealedSummary must NOT be
		// misclassified as a sealed-only conflict.
		s := o.State
		s.SealedEpochs = []SealedEpoch{{Epoch: "e_legacy_zero", LastSeq: 0, SealedAt: time.Now().UTC()}}
		requireOK(t, o.persist(s))
		e0 := o.State.Epoch
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
		if o.State.Epoch == e0 || resets != 1 {
			t.Fatalf("empty SealedSummary should trigger active conflict rotation, got epoch=%s resets=%d", o.State.Epoch, resets)
		}
		// Build two real sealed epochs: E1:1 and E2:2.
		accumulate(t, o, 1)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
		e1 := o.State.Epoch
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
		for range 2 {
			accumulate(t, o, 1)
			requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
		}
		e2 := o.State.Epoch
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
		if o.SealedSummary() != e2+":2,"+e1+":1" {
			t.Fatalf("expected 2 sealed epochs in summary, got %q", o.SealedSummary())
		}
		e3 := o.State.Epoch
		// Sealed-only conflict clears all sealed epochs after recording both in quarantine evidence.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
			LedgerRecoveryStatus: "conflict",
			PanelGeneration:      "gen",
			LedgerCommittedSeq:   0,
			LedgerCommittedHash:  "",
			LedgerMissingEpochs:  e1 + ":1..1",
		}))
		if o.State.Epoch != e3 || len(o.State.SealedEpochs) != 0 || o.SealedSummary() != "" {
			t.Fatalf("expected all sealed epochs cleared on E3, got epoch=%s sealed=%+v", o.State.Epoch, o.State.SealedEpochs)
		}
		records := readQuarantineRecords(t, o.Path)
		sealedRec := findQuarantineByReason(records, "sealed_cursor_conflict")
		if sealedRec == nil || len(sealedRec.SealedEpochs) < 2 || sealedRec.SealedEpochs[0].Epoch != e2 || sealedRec.SealedEpochs[0].LastSeq != 2 || sealedRec.SealedEpochs[1].Epoch != e1 || sealedRec.SealedEpochs[1].LastSeq != 1 || sealedRec.Conflict == nil || sealedRec.Conflict.MissingEpochs != e1+":1..1" {
			t.Fatalf("missing multi-epoch evidence in quarantine record: %+v", sealedRec)
		}
		o = testOutbox(t, o.Path)
		assertNoCorruptFiles(t, o.Path)
		if !o.State.valid() || o.State.Epoch != e3 || len(o.State.SealedEpochs) != 0 {
			t.Fatalf("reloaded multi-epoch state invalid: %+v", o.State)
		}
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "ok", PanelGeneration: "gen"}))
		requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}}, 2, 2))
		if o.State.AckedTopologyRev != 2 {
			t.Fatalf("failed to advance revision after clearing multiple sealed epochs: %d", o.State.AckedTopologyRev)
		}
	})

	t.Run("active_epoch_sealed_at_matching_watermark_converges_in_two_syncs", func(t *testing.T) {
		o := testOutbox(t, "")
		a := &testLedger{}
		resets := 0
		o.OnConflictReset = func() { resets++ }
		accumulate(t, o, 1)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, okLedger))
		e1 := o.State.Epoch
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
		// Advance E2 to seq 1 while E1:1 is in SealedEpochs.
		accumulate(t, o, 1)
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{}))
		e2 := o.State.Epoch
		h2 := o.State.LastAckedHash
		// Sync #1: server has E2 itself Sealed at (1, h2). First conflict clears SealedEpochs.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
			LedgerRecoveryStatus: "conflict",
			PanelGeneration:      "gen",
			LedgerCommittedSeq:   1,
			LedgerCommittedHash:  h2,
		}))
		if o.State.Epoch != e2 || len(o.State.SealedEpochs) != 0 || resets != 1 {
			t.Fatalf("expected Sync #1 to clear SealedEpochs first, got epoch=%s sealed=%+v resets=%d", o.State.Epoch, o.State.SealedEpochs, resets)
		}
		// Sync #2: SealedSummary is now empty, server still reports conflict on E2 at (1, h2).
		// Outbox falls back to active conflict and rotates E2:1 into SealedEpochs -> fresh E3.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{
			LedgerRecoveryStatus: "conflict",
			PanelGeneration:      "gen",
			LedgerCommittedSeq:   1,
			LedgerCommittedHash:  h2,
		}))
		if o.State.Epoch == e2 || o.State.Epoch == e1 || o.SealedSummary() != e2+":1" || o.State.LastAckedSeq != 0 || resets != 2 {
			t.Fatalf("expected Sync #2 to rotate sealed active epoch E2, got epoch=%s summary=%q resets=%d", o.State.Epoch, o.SealedSummary(), resets)
		}
		// Sync #3: server sees fresh E3 + settled E2:1 -> ok.
		requireOK(t, o.FlushAndReconcile(t.Context(), a, SyncMeta{LedgerRecoveryStatus: "ok", PanelGeneration: "gen"}))
		requireOK(t, o.AdvanceRevision(map[string]struct{}{"vless:21": {}}, 2, 2))
		if o.State.AckedTopologyRev != 2 {
			t.Fatalf("failed to converge after 2-sync fallback: %d", o.State.AckedTopologyRev)
		}
	})
}
