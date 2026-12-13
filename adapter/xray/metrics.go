package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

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
//
//	"user>>><email>>>>traffic>>>uplink"
//	"user>>><email>>>>traffic>>>downlink"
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

type MetricsTracker = core.MetricsTracker

func NewMetricsTracker() *MetricsTracker { return core.NewMetricsTracker(true) }
