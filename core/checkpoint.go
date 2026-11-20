package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type trafficCheckpointFile struct {
	Version int                             `json:"version"`
	Pending map[string]map[string][2]int64 `json:"pending"`
}

// TrafficCheckpoint persists uncommitted per-inbound, per-user traffic deltas
// atomically (0600 + fsync + rename) so unpushed traffic survives process crashes
// or panel outages without losing billing data (R-02).
type TrafficCheckpoint struct {
	path      string
	mu        sync.Mutex
	lastBytes []byte
}

func NewTrafficCheckpoint(path string) *TrafficCheckpoint {
	if path == "" {
		return nil
	}
	return &TrafficCheckpoint{path: path}
}

func (c *TrafficCheckpoint) Path() string {
	if c == nil {
		return ""
	}
	return c.path
}

// Load restores any previously saved uncommitted deltas into hook. Missing
// checkpoint files are treated cleanly as empty state.
func (c *TrafficCheckpoint) Load(hook *TrafficHook) (int, error) {
	if c == nil || c.path == "" || hook == nil {
		return 0, nil
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("read traffic checkpoint %q: %w", c.path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return 0, nil
	}
	var payload trafficCheckpointFile
	if err := json.Unmarshal(data, &payload); err != nil {
		// Preserve the corrupted file before returning so later Saves do not
		// silently destroy forensic/recovery evidence.
		if rbErr := os.Rename(c.path, c.path+".corrupt"); rbErr != nil {
			return 0, fmt.Errorf("parse traffic checkpoint %q (and failed to back up to %s.corrupt: %v): %w", c.path, c.path, rbErr, err)
		}
		return 0, fmt.Errorf("parse traffic checkpoint %q (backed up to %s.corrupt): %w", c.path, c.path, err)
	}
	restored := 0
	for tag, users := range payload.Pending {
		for user, delta := range users {
			if delta[0] <= 0 && delta[1] <= 0 {
				continue
			}
			st := hook.Storage(tag, user)
			if delta[0] > 0 {
				st.UpCounter.Add(delta[0])
			}
			if delta[1] > 0 {
				st.DownCounter.Add(delta[1])
			}
			restored++
		}
	}
	c.mu.Lock()
	c.lastBytes = data
	c.mu.Unlock()
	return restored, nil
}

// Save atomically persists pending deltas to disk. Identical consecutive
// snapshots are skipped to avoid unnecessary disk writes.
func (c *TrafficCheckpoint) Save(pending map[string]map[string][2]int64) error {
	if c == nil || c.path == "" {
		return nil
	}
	filtered := make(map[string]map[string][2]int64)
	for tag, users := range pending {
		for user, delta := range users {
			if delta[0] <= 0 && delta[1] <= 0 {
				continue
			}
			if filtered[tag] == nil {
				filtered[tag] = make(map[string][2]int64)
			}
			filtered[tag][user] = delta
		}
	}

	data, err := json.Marshal(trafficCheckpointFile{
		Version: 1,
		Pending: filtered,
	})
	if err != nil {
		return fmt.Errorf("marshal traffic checkpoint: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes.Equal(c.lastBytes, data) {
		return nil
	}

	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir checkpoint dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".mini-agent-shell-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp checkpoint: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, c.path); err != nil {
		return fmt.Errorf("replace traffic checkpoint %q: %w", c.path, err)
	}
	cleanup = false
	c.lastBytes = data
	return nil
}
