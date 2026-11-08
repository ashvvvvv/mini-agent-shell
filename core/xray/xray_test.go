package xray

import (
	"crypto/rand"
	"encoding/base64"
	"path/filepath"
	"testing"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"
)

func randomBase64RawURLKey(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestXboardVLESSRealityAndMLKEM768ConfigAndLiveUserHotReload(t *testing.T) {
	realityPriv := randomBase64RawURLKey(t, 32)
	mldsaSeed := randomBase64RawURLKey(t, 32)
	pqKey := randomBase64RawURLKey(t, 64)

	nodeCfg := panelapi.NodeConfig{
		Protocol:   "vless",
		ListenIP:   "127.0.0.1",
		ServerPort: 38443,
		Network:    "tcp",
		TLS:        2,
		Flow:       "xtls-rprx-vision",
		Encryption: "mlkem768x25519plus",
		EncryptionSettings: panelapi.EncryptionSettings{
			Mode:          "native",
			Ticket:        "600s",
			ServerPadding: "100-111-1111.75-0-111.50-0-3333",
			PrivateKey:    pqKey,
		},
		TLSSettings: panelapi.TLSSettings{
			ServerName:  "www.microsoft.com",
			Dest:        "www.microsoft.com",
			ServerPort:  "443",
			ShortID:     "1a2b3c4d",
			PrivateKey:  realityPriv,
			Mldsa65Seed: mldsaSeed,
			Xver:        "0",
		},
	}

	rawJSON, err := BuildXrayConfigFromNode(nodeCfg, XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "config.json")})
	if err != nil {
		t.Fatalf("BuildXrayConfigFromNode: %v", err)
	}

	userMgr := core.NewUserManager(100)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineFromBytes(rawJSON, core.HY2Tuning{}, hook)
	if err != nil {
		t.Fatalf("NewEngineFromBytes: %v", err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer engine.Close()

	// Apply initial users
	u1 := panelapi.User{ID: 101, UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", SpeedLimit: 50}
	u2 := panelapi.User{ID: 102, UUID: "22222222-2222-3333-4444-555555555555", SpeedLimit: 0}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}

	// Update speed limit on u1 (no session drop) and remove u2, add u3
	u1Updated := panelapi.User{ID: 101, UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", SpeedLimit: 100}
	u3 := panelapi.User{ID: 103, UUID: "33333333-2222-3333-4444-555555555555", SpeedLimit: 25}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Updated, u3}); err != nil {
		t.Fatalf("ApplyEngine delta: %v", err)
	}
}

func TestXboardHysteria2SalamanderBrutalAndLiveUserHotReload(t *testing.T) {
	tmpDir := t.TempDir()
	nodeCfg := panelapi.NodeConfig{
		Protocol:              "hysteria2",
		ListenIP:              "127.0.0.1",
		ServerPort:            38444,
		Version:               2,
		ServerName:            "example.com",
		UpMbps:                100,
		DownMbps:              200,
		IgnoreClientBandwidth: true,
		Obfs:                  "salamander",
		ObfsPassword:          "salamander-secret-pw",
	}

	rawJSON, err := BuildXrayConfigFromNode(nodeCfg, XboardGenerateOptions{
		Out:      filepath.Join(tmpDir, "config.json"),
		CertPath: filepath.Join(tmpDir, "cert.pem"),
		KeyPath:  filepath.Join(tmpDir, "key.pem"),
	})
	if err != nil {
		t.Fatalf("BuildXrayConfigFromNode hy2: %v", err)
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineFromBytes(rawJSON, core.HY2Tuning{}, hook)
	if err != nil {
		t.Fatalf("NewEngineFromBytes hy2: %v", err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("engine.Start hy2: %v", err)
	}
	defer engine.Close()

	u1 := panelapi.User{ID: 201, UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", Password: "pw1", SpeedLimit: 30}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine hy2 add: %v", err)
	}
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatalf("ApplyEngine hy2 remove: %v", err)
	}
}
