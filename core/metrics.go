package core

import (
	"maps"
	"mini-agent-shell/panelapi"
	"strings"
	"sync"
)

// MetricsTracker converts cumulative counters to deltas. Only Xray embeds an
// inbound tag in the counter key. Other adapters use the literal identity.
type MetricsTracker struct {
	mu     sync.Mutex
	last   map[string][2]int64
	tagged bool
}

func NewMetricsTracker(tagged bool) *MetricsTracker {
	return &MetricsTracker{last: make(map[string][2]int64), tagged: tagged}
}
func (t *MetricsTracker) Seed(initial map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.Copy(t.last, initial)
}
func (t *MetricsTracker) ExportBaseline() map[string][2]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.last)
}
func (t *MetricsTracker) ImportBaseline(last map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.last = make(map[string][2]int64, len(last))
	maps.Copy(t.last, last)
}
func (t *MetricsTracker) Reset() { t.ImportBaseline(nil) }

// Restore leaves the freshly seeded snapshot intact when the process cannot
// be identified. An observed process change starts a new counter lifetime.
func (t *MetricsTracker) Restore(b panelapi.TrackerBaseline, pid int, start uint64) {
	if pid <= 0 || start == 0 {
		return
	}
	if pid != b.PID || start != b.StartTime {
		t.Reset()
		return
	}
	t.ImportBaseline(b.Last)
}
func (t *MetricsTracker) Baseline(pid int, start uint64) (panelapi.TrackerBaseline, bool) {
	if pid <= 0 || start == 0 {
		return panelapi.TrackerBaseline{}, false
	}
	return panelapi.TrackerBaseline{PID: pid, StartTime: start, Last: t.ExportBaseline()}, true
}

// ResetOnRestart preserves unaffected counters during a partial Xray reload or
// mita proxy restart, resetting only missing users or individual directions
// that actually dropped.
func (t *MetricsTracker) ResetOnRestart(current map[string][2]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, prev := range t.last {
		cur, ok := current[key]
		if !ok {
			delete(t.last, key)
			continue
		}
		if cur[0] < prev[0] {
			prev[0] = 0
		}
		if cur[1] < prev[1] {
			prev[1] = 0
		}
		t.last[key] = prev
	}
}
func (t *MetricsTracker) Apply(current map[string][2]int64, hook *TrafficHook, defaultTag string) {
	t.ApplyWithTag(current, hook, func(key string) (string, string) {
		if t.tagged {
			if prefix, raw, ok := strings.Cut(key, "|"); ok && prefix != "" && raw != "" {
				return prefix, raw
			}
		}
		return defaultTag, key
	})
}

func (t *MetricsTracker) ApplyWithTag(current map[string][2]int64, hook *TrafficHook, resolve func(key string) (tag, user string)) {
	if hook == nil || len(current) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, cur := range current {
		prev := t.last[key]
		t.last[key] = cur
		delta := cur
		for j, n := range cur {
			if n >= prev[j] {
				delta[j] -= prev[j]
			}
		}
		if delta[0] <= 0 && delta[1] <= 0 {
			continue
		}
		tag, user := resolve(key)
		st := hook.Storage(tag, user)
		if delta[0] > 0 {
			st.UpCounter.Add(delta[0])
		}
		if delta[1] > 0 {
			st.DownCounter.Add(delta[1])
		}
	}
}
