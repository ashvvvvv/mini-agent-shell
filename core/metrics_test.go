package core

import (
	"mini-agent-shell/panelapi"
	"testing"
)

func TestProcessBaselineRestore(t *testing.T) {
	for _, tc := range []struct {
		pid   int
		start uint64
		want  int64
	}{{7, 19, 7}, {7, 20, 107}, {8, 19, 107}, {0, 0, 2}} {
		tracker := NewMetricsTracker(true)
		tracker.Seed(map[string][2]int64{"tag|1": {105, 0}})
		b := panelapi.TrackerBaseline{PID: 7, StartTime: 19, Last: map[string][2]int64{"tag|1": {100, 0}}}
		tracker.Restore(b, tc.pid, tc.start)
		h := NewTrafficHook(nil)
		tracker.Apply(map[string][2]int64{"tag|1": {107, 0}}, h, "other")
		if got := h.SnapshotDelta()["tag"]["1"][0]; got != tc.want {
			t.Fatalf("pid %d start %d got %d want %d", tc.pid, tc.start, got, tc.want)
		}
	}
}
