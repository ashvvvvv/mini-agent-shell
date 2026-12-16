package core

import (
	"encoding/json"
	"fmt"
	"strings"
)

const maxCoreOverrideBytes = 16 * 1024

var blockedOverrideKeys = map[string]struct{}{
	"plugin":                {},
	"pluginopts":            {},
	"command":               {},
	"exec":                  {},
	"access":                {},
	"error":                 {},
	"output":                {},
	"file":                  {},
	"rulesfile":             {},
	"cert":                  {},
	"key":                   {},
	"certificate":           {},
	"certificatefile":       {},
	"keyfile":               {},
	"certificatepath":       {},
	"keypath":               {},
	"hostkeypath":           {},
	"hostprivatekey":        {},
	"hostprivatekeyed25519": {},
}

func normalizeOverrideKey(k string) string {
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range strings.ToLower(strings.TrimSpace(k)) {
		if r != '_' && r != '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SanitizeCoreOverride validates and deep-clones an inbound JSON override map,
// rejecting arbitrary command/plugin hooks and host file-path overrides.
func SanitizeCoreOverride(m map[string]any) (map[string]any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal core_override: %w", err)
	}
	if len(raw) > maxCoreOverrideBytes {
		return nil, fmt.Errorf("core_override exceeds %d bytes", maxCoreOverrideBytes)
	}
	var cloned map[string]any
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return nil, fmt.Errorf("unmarshal core_override: %w", err)
	}
	if err := checkOverrideValue(cloned, 0); err != nil {
		return nil, err
	}
	return cloned, nil
}

func checkOverrideValue(v any, depth int) error {
	if depth > 16 {
		return fmt.Errorf("core_override nesting too deep")
	}
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if _, bad := blockedOverrideKeys[normalizeOverrideKey(k)]; bad {
				return fmt.Errorf("core_override forbids key %q", k)
			}
			if err := checkOverrideValue(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := checkOverrideValue(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeepMergeMap recursively merges src into dst without aliasing nested maps or slices.
func DeepMergeMap(dst, src map[string]any) map[string]any {
	if dst == nil {
		dst = map[string]any{}
	}
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			dstMap, _ := dst[k].(map[string]any)
			dst[k] = DeepMergeMap(dstMap, srcMap)
			continue
		}
		dst[k] = cloneJSONValue(v)
	}
	return dst
}

func cloneJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return DeepMergeMap(nil, x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = cloneJSONValue(x[i])
		}
		return out
	default:
		return v
	}
}
