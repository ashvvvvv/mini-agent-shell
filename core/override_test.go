package core

import (
	"strings"
	"testing"

	"mini-agent-shell/panelapi"
)

func TestSanitizeCoreOverrideAndDeepMerge(t *testing.T) {
	for _, forbidden := range []string{
		"plugin", "plugin_opts", "pluginOpts", "command", "exec",
		"access", "error", "output", "file", "rulesFile",
		"cert", "key", "certificateFile", "key_path", "host_private_key_ed25519",
	} {
		_, err := SanitizeCoreOverride(map[string]any{
			"nested": map[string]any{forbidden: "bad"},
		})
		if err == nil {
			t.Fatalf("expected SanitizeCoreOverride to reject forbidden key %q", forbidden)
		}
	}

	huge := strings.Repeat("a", maxCoreOverrideBytes+10)
	if _, err := SanitizeCoreOverride(map[string]any{"pad": huge}); err == nil {
		t.Fatal("expected size cap error for >16KB override")
	}

	src := map[string]any{
		"streamSettings": map[string]any{
			"network":       "xhttp",
			"xhttpSettings": map[string]any{"path": "/api", "mode": "packet-up"},
		},
	}
	clean, err := SanitizeCoreOverride(src)
	if err != nil {
		t.Fatalf("SanitizeCoreOverride valid: %v", err)
	}
	dst := map[string]any{
		"tag": "vless-in",
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "reality",
		},
	}
	merged := DeepMergeMap(dst, clean)
	ss := merged["streamSettings"].(map[string]any)
	if ss["network"] != "xhttp" || ss["security"] != "reality" {
		t.Fatalf("unexpected merged streamSettings: %#v", ss)
	}

	// Verify InboundIRFromNodeConfig attaches sanitized CoreOverride.
	ir, err := InboundIRFromNodeConfig(panelapi.NodeConfig{
		Protocol:     "vless",
		ServerPort:   443,
		CoreOverride: src,
		TLSSettings:  panelapi.TLSSettings{ServerName: "example.com", PrivateKey: "priv"},
	}, XboardGenerateOptions{})
	if err != nil {
		t.Fatalf("InboundIRFromNodeConfig: %v", err)
	}
	if len(ir.CoreOverride) == 0 {
		t.Fatal("expected CoreOverride on InboundIR")
	}
}
