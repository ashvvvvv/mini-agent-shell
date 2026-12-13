package mita

import (
	"encoding/json"
	"fmt"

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

type MetricsTracker = core.MetricsTracker

func NewMetricsTracker() *MetricsTracker { return core.NewMetricsTracker(false) }
