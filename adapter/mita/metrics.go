package mita

import (
	"encoding/json"
	"fmt"
	"sync"

	"mini-agent-shell/core"
)

type mitaMetricsPayload struct {
	Users map[string]struct {
		UploadBytes   int64 `json:"UploadBytes"`
		DownloadBytes int64 `json:"DownloadBytes"`
	} `json:"users"`
}

// ParseMetricsJSON extracts per-user cumulative [UploadBytes, DownloadBytes]
// from the JSON output of `mita get metrics`.
func ParseMetricsJSON(raw []byte) (map[string][2]int64, error) {
	objBytes, err := extractJSONObject(raw)
	if err != nil {
		return nil, err
	}
	var payload mitaMetricsPayload
	if err := json.Unmarshal(objBytes, &payload); err != nil {
		return nil, fmt.Errorf("parse mita metrics json: %w", err)
	}
	out := make(map[string][2]int64, len(payload.Users))
	for user, m := range payload.Users {
		if user == "" {
			continue
		}
		out[user] = [2]int64{m.UploadBytes, m.DownloadBytes}
	}
	return out, nil
}

// MetricsTracker converts mita's monotonic per-user cumulative counters into
// incremental deltas fed into core.TrafficHook. It handles mita daemon restarts
// (counter reset to 0) without losing traffic or emitting negative deltas.
type MetricsTracker struct {
	mu   sync.Mutex
	last map[string][2]int64
}

func NewMetricsTracker() *MetricsTracker {
	return &MetricsTracker{
		last: make(map[string][2]int64),
	}
}

// Seed records an initial snapshot on attach so historical lifetime counters
// accumulated before mini-agent-shell attached are not double-billed.
func (t *MetricsTracker) Seed(initial map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for user, vals := range initial {
		t.last[user] = vals
	}
}

// Apply computes deltas since the previous observation and adds them to hook.
func (t *MetricsTracker) Apply(current map[string][2]int64, hook *core.TrafficHook, inboundTag string) {
	if hook == nil || len(current) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for user, cur := range current {
		prev, seen := t.last[user]
		var dUp, dDown int64
		if !seen {
			dUp = cur[0]
			dDown = cur[1]
		} else {
			if cur[0] >= prev[0] {
				dUp = cur[0] - prev[0]
			} else {
				// mita daemon restarted and counters reset from 0.
				dUp = cur[0]
			}
			if cur[1] >= prev[1] {
				dDown = cur[1] - prev[1]
			} else {
				dDown = cur[1]
			}
		}
		t.last[user] = cur
		if dUp > 0 || dDown > 0 {
			st := hook.Storage(inboundTag, user)
			if dUp > 0 {
				st.UpCounter.Add(dUp)
			}
			if dDown > 0 {
				st.DownCounter.Add(dDown)
			}
		}
	}
}
