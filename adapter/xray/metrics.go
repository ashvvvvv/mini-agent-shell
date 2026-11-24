package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"mini-agent-shell/core"
)

type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(v)
	return nil
}

type queryStatsPayload struct {
	Stat []struct {
		Name  string    `json:"name"`
		Value flexInt64 `json:"value"`
	} `json:"stat"`
}

// ParseStatsJSON extracts per-user cumulative [uplink, downlink] bytes from the
// JSON output of `xray api statsquery -pattern "user>>>"`.
// Stat counter names follow Xray's format:
//   "user>>><email>>>>traffic>>>uplink"
//   "user>>><email>>>>traffic>>>downlink"
func ParseStatsJSON(raw []byte) (map[string][2]int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return map[string][2]int64{}, nil
	}
	objBytes, err := extractJSONObject(trimmed)
	if err != nil {
		return nil, err
	}
	var payload queryStatsPayload
	if err := json.Unmarshal(objBytes, &payload); err != nil {
		return nil, fmt.Errorf("parse xray statsquery json: %w", err)
	}
	out := make(map[string][2]int64, len(payload.Stat)/2)
	for _, s := range payload.Stat {
		parts := strings.Split(s.Name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		email := parts[1]
		if email == "" {
			continue
		}
		cur := out[email]
		switch parts[3] {
		case "uplink":
			cur[0] = int64(s.Value)
		case "downlink":
			cur[1] = int64(s.Value)
		default:
			continue
		}
		out[email] = cur
	}
	return out, nil
}

// MetricsTracker converts Xray's monotonic cumulative user stats into deltas
// fed into core.TrafficHook, with baseline seeding on attach and restart-zero
// protection when Xray restarts externally.
type MetricsTracker struct {
	mu   sync.Mutex
	last map[string][2]int64
}

func NewMetricsTracker() *MetricsTracker {
	return &MetricsTracker{
		last: make(map[string][2]int64),
	}
}

func (t *MetricsTracker) Seed(initial map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for email, vals := range initial {
		t.last[email] = vals
	}
}

// ResetOnRestart reconciles baseline counters after an external Xray restart
// is detected (e.g. an inbound's live user count drops to 0). By comparing
// against a fresh `statsquery` snapshot, any counters that still exist at or
// above their previous values are preserved (preventing double-billing on
// partial drift), while entries that disappeared or regressed after a real
// restart are cleared so post-restart traffic is billed from 0.
func (t *MetricsTracker) ResetOnRestart(current map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for email, prev := range t.last {
		cur, ok := current[email]
		if !ok || cur[0] < prev[0] || cur[1] < prev[1] {
			delete(t.last, email)
		}
	}
}

// Apply computes monotonic deltas since the previous poll and attributes them
// to hook. If an email carries a "<inboundTag>|<rawUser>" prefix (multi-inbound
// topology mode), it routes to that exact inbound tag; otherwise defaultTag is used.
func (t *MetricsTracker) Apply(current map[string][2]int64, hook *core.TrafficHook, defaultTag string) {
	if hook == nil || len(current) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for email, cur := range current {
		prev, seen := t.last[email]
		var dUp, dDown int64
		if !seen {
			dUp = cur[0]
			dDown = cur[1]
		} else {
			if cur[0] >= prev[0] {
				dUp = cur[0] - prev[0]
			} else {
				// Xray process restarted and counters reset to 0.
				dUp = cur[0]
			}
			if cur[1] >= prev[1] {
				dDown = cur[1] - prev[1]
			} else {
				dDown = cur[1]
			}
		}
		t.last[email] = cur
		if dUp > 0 || dDown > 0 {
			tag := defaultTag
			rawUser := email
			if prefix, rest, ok := strings.Cut(email, "|"); ok && prefix != "" && rest != "" {
				tag = prefix
				rawUser = rest
			}
			st := hook.Storage(tag, rawUser)
			if dUp > 0 {
				st.UpCounter.Add(dUp)
			}
			if dDown > 0 {
				st.DownCounter.Add(dDown)
			}
		}
	}
}
