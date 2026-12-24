package mita

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
)

type fakeMitaRunner struct {
	statusOutput   string
	statusErrOnce  bool
	stopErr        error
	liveConfigJSON string
	metricsOutput  string
	calls          [][]string
	lastReplaced   map[string]any
}

func (f *fakeMitaRunner) Run(_ context.Context, bin string, args ...string) ([]byte, []byte, error) {
	cp := append([]string(nil), args...)
	if bin == "systemctl" {
		f.calls = append(f.calls, append([]string{"systemctl"}, cp...))
		return []byte("ok"), nil, nil
	}
	f.calls = append(f.calls, cp)
	cmd := strings.Join(args, " ")
	switch {
	case cmd == "status":
		if f.statusErrOnce {
			f.statusErrOnce = false
			return nil, nil, fmt.Errorf("dial unix /var/run/mita.sock: no such file")
		}
		return []byte(f.statusOutput), nil, nil
	case cmd == "describe config":
		return []byte(f.liveConfigJSON), nil, nil
	case cmd == "get metrics":
		return []byte(f.metricsOutput), nil, nil
	case strings.HasPrefix(cmd, "replace config ") && len(args) == 3:
		b, err := os.ReadFile(args[2])
		if err != nil {
			return nil, nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, nil, err
		}
		f.lastReplaced = m
		return []byte("ok"), nil, nil
	case cmd == "stop":
		if f.stopErr != nil {
			return nil, nil, f.stopErr
		}
		return []byte("ok"), nil, nil
	case cmd == "reload" || cmd == "start":
		return []byte("ok"), nil, nil
	default:
		return nil, nil, fmt.Errorf("unexpected command: %s", cmd)
	}
}

func TestMitaAttachModePreservesConfigHotReloadsAndAccountsMetrics(t *testing.T) {
	userUUID := "b831381d-6324-4d53-ad4f-8cda48b30811"
	runner := &fakeMitaRunner{
		statusOutput: "mita server daemon is running.\nproxy status: RUNNING\n",
		liveConfigJSON: `2026-11-19 08:00:00 INFO {
			"portBindings": [{"portRange": "20000-20010", "protocol": "TCP"}],
			"mtu": 1400,
			"trafficPattern": {"seed": 42, "unlockAll": true},
			"users": [{"name": "old-user", "password": "old-password"}]
		}`,
		// Historical traffic accumulated BEFORE mini-agent-shell attached.
		metricsOutput: `2026-11-19 08:00:00 INFO {
			"traffic": {"DownloadBytes": 900000, "UploadBytes": 400000},
			"users": {
				"` + userUUID + `": {"DownloadBytes": 500000, "UploadBytes": 200000}
			}
		}`,
	}

	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		InboundTag: "mieru-in",
	}, hook, runner)
	if err != nil {
		t.Fatalf("NewEngineWithRunner: %v", err)
	}
	if err := engine.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer engine.Close()

	// 1. Initial user sync -> must call `replace config` + `reload` (zero downtime)
	//    and preserve existing portBindings + trafficPattern.
	u1 := panelapi.User{ID: 301, UUID: userUUID, SpeedLimit: 50}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}
	if runner.lastReplaced == nil {
		t.Fatal("expected replace config to be called")
	}
	if _, ok := runner.lastReplaced["trafficPattern"]; !ok {
		t.Fatal("expected existing trafficPattern from live mita config to be preserved")
	}
	usersSlice, _ := runner.lastReplaced["users"].([]any)
	if len(usersSlice) != 1 {
		t.Fatalf("expected 1 user, got %#v", usersSlice)
	}
	uObj := usersSlice[0].(map[string]any)
	if uObj["name"] != userUUID || uObj["password"] != userUUID {
		t.Fatalf("unexpected mita user entry: %#v", uObj)
	}

	// Verify reload (NOT stop/start) was invoked.
	callsBeforeSpeedUpdate := len(runner.calls)
	if got := strings.Join(runner.calls[callsBeforeSpeedUpdate-1], " "); got != "reload" {
		t.Fatalf("expected last command to be reload, got %q", got)
	}

	// 2. Speed-limit-only update must NOT invoke any mita CLI command!
	u1Faster := panelapi.User{ID: 301, UUID: userUUID, SpeedLimit: 200}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Faster}); err != nil {
		t.Fatalf("ApplyEngine speed limit only: %v", err)
	}
	if len(runner.calls) != callsBeforeSpeedUpdate {
		t.Fatalf("expected 0 CLI calls on speed-limit-only update, got %v", runner.calls[callsBeforeSpeedUpdate:])
	}

	// 3. Poll metrics BEFORE any new traffic -> historical 500000/200000 must NOT be billed!
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats initial: %v", err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 delta for pre-attach historical metrics, got %v", snap)
	}

	// 4. Simulate new traffic (+1500 up, +3000 down).
	runner.metricsOutput = `{
		"users": {
			"` + userUUID + `": {"DownloadBytes": 503000, "UploadBytes": 201500}
		}
	}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats delta: %v", err)
	}
	delta1 := hook.SnapshotDelta()
	if got := delta1["mieru-in"]["301"]; got != [2]int64{1500, 3000} {
		t.Fatalf("delta1[mieru-in][301] = %v, want [1500 3000]", got)
	}
	hook.CommitSnapshot(delta1)

	// 5. Simulate mita daemon restart (counters reset to smaller values: up=400, down=800).
	runner.metricsOutput = `{
		"users": {
			"` + userUUID + `": {"DownloadBytes": 800, "UploadBytes": 400}
		}
	}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats after restart: %v", err)
	}
	delta2 := hook.SnapshotDelta()
	if got := delta2["mieru-in"]["301"]; got != [2]int64{400, 800} {
		t.Fatalf("delta2 after restart = %v, want [400 800]", got)
	}

	// 6. Remove all users -> emits placeholder user so mita replace config stays valid.
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatalf("ApplyEngine empty: %v", err)
	}
	emptyUsers := runner.lastReplaced["users"].([]any)
	if len(emptyUsers) != 1 || !strings.HasPrefix(emptyUsers[0].(map[string]any)["name"].(string), "__empty_") {
		t.Fatalf("expected random __empty_ placeholder user when 0 panel users exist, got %#v", emptyUsers)
	}
}

func TestMitaEgressInjectionTriggersOneTimeRestartThenReload(t *testing.T) {
	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": [{"name": "a", "password": "b"}]}`,
		metricsOutput:  `{}`,
	}
	userMgr := core.NewUserManager(500)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		EgressProxy: &core.EgressEndpoint{
			Host:     "127.0.0.1",
			Port:     10809,
			Username: "sh_u",
			Password: "sh_p",
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}

	// First sync must inject egress and run stop + start once.
	u1 := panelapi.User{ID: 1, UUID: "uuid-1"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatal(err)
	}
	if _, ok := runner.lastReplaced["egress"]; !ok {
		t.Fatal("expected egress block to be injected")
	}
	n := len(runner.calls)
	if strings.Join(runner.calls[n-2], " ") != "stop" || strings.Join(runner.calls[n-1], " ") != "start" {
		t.Fatalf("expected one-time stop+start for egress change, got %v", runner.calls[n-2:])
	}

	// Second user change must use zero-downtime reload!
	u2 := panelapi.User{ID: 2, UUID: "uuid-2"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(runner.calls[len(runner.calls)-1], " "); got != "reload" {
		t.Fatalf("expected reload on subsequent user sync, got %q", got)
	}
}

func TestMitaUserPassthroughInjectsDollarUserAndSkipsMetricsPolling(t *testing.T) {
	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": [{"name": "a", "password": "b"}]}`,
		metricsOutput:  `{"users": {"uuid-1": {"DownloadBytes": 999, "UploadBytes": 999}}}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            10809,
			Username:        "sh_static",
			Password:        "sh_secret",
			UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}

	// Start must NOT call `get metrics` in passthrough mode.
	for _, call := range runner.calls {
		if strings.Join(call, " ") == "get metrics" {
			t.Fatalf("Start() unexpectedly invoked `get metrics` in UserPassthrough mode: %v", runner.calls)
		}
	}

	u1 := panelapi.User{ID: 1, UUID: "uuid-1", SpeedLimit: 50}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatal(err)
	}

	egressObj, _ := runner.lastReplaced["egress"].(map[string]any)
	proxies, _ := egressObj["proxies"].([]any)
	if len(proxies) != 1 {
		t.Fatalf("expected 1 egress proxy, got %#v", egressObj)
	}
	p0, _ := proxies[0].(map[string]any)
	auth, _ := p0["socks5Authentication"].(map[string]any)
	if auth["user"] != "$USER" || auth["password"] != "sh_secret" {
		t.Fatalf("socks5Authentication = %#v, want user=$USER password=sh_secret", auth)
	}

	callsBeforePoll := len(runner.calls)
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatalf("PollStats: %v", err)
	}
	if len(runner.calls) != callsBeforePoll {
		t.Fatalf("PollStats unexpectedly invoked CLI in UserPassthrough mode: %v", runner.calls[callsBeforePoll:])
	}
}

func TestMarshalMitaConfigIR(t *testing.T) {
	cfg := panelapi.NodeConfig{
		Protocol:   "mieru",
		ListenIP:   "0.0.0.0",
		ServerPort: 20000,
		ProtocolSettings: map[string]any{
			"transport":  "TCP+UDP",
			"port_range": "20000-20005",
			"mtu":        1400,
		},
	}
	ir, err := core.BuildSingleNodeIR(cfg, core.XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "mita.json")})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	pbs, _ := m["portBindings"].([]any)
	if len(pbs) != 2 {
		t.Fatalf("expected 2 portBindings, got %#v", m["portBindings"])
	}
}

func TestMitaPollBeforeStopAndReset(t *testing.T) {
	runner := &fakeMitaRunner{statusOutput: "running", liveConfigJSON: `{"users":[]}`, metricsOutput: `{"users":{"1":{"UploadBytes":10}}}`}
	hook := core.NewTrafficHook(core.NewUserManager(0))
	e, err := NewEngineWithRunner(core.AttachOptions{EgressProxy: &core.EgressEndpoint{Host: "127.0.0.1", Port: 1080}}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	baseline := e.tracker.ExportBaseline()
	e.tracker.Reset()
	e.tracker.ImportBaseline(baseline)
	baseline["1"] = [2]int64{}
	if e.tracker.ExportBaseline()["1"][0] != 10 {
		t.Fatal("baseline aliased caller map")
	}
	runner.metricsOutput = `{"users":{"1":{"UploadBytes":13}}}`
	if err = e.ApplyUsersByInbound(map[string][]panelapi.User{"mieru-in": {{ID: 1, UUID: "one"}}}, nil); err != nil {
		t.Fatal(err)
	}
	n := len(runner.calls)
	if n < 3 || strings.Join(runner.calls[n-3], " ") != "get metrics" || runner.calls[n-2][0] != "stop" || runner.calls[n-1][0] != "start" {
		t.Fatal(runner.calls)
	}
	if len(e.tracker.ExportBaseline()) != 0 || hook.SnapshotDelta()["mieru-in"]["1"][0] != 3 {
		t.Fatal("lost final sample or stale baseline")
	}
}

func TestMitaStopOnCloseOnlyInManagedMode(t *testing.T) {
	// Attach mode (StopOnClose == false): Close() must NOT stop host daemon.
	attachRunner := &fakeMitaRunner{statusOutput: "proxy status: RUNNING", liveConfigJSON: `{"users":[]}`, metricsOutput: `{}`}
	eAttach, err := NewEngineWithRunner(core.AttachOptions{BinaryPath: "mita", StopOnClose: false}, core.NewTrafficHook(core.NewUserManager(0)), attachRunner)
	if err != nil {
		t.Fatal(err)
	}
	if err := eAttach.Start(); err != nil {
		t.Fatal(err)
	}
	if err := eAttach.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range attachRunner.calls {
		if len(c) > 0 && c[0] == "stop" {
			t.Fatalf("attach mode Close() unexpectedly stopped mita daemon: %v", attachRunner.calls)
		}
	}

	// Managed mode (StopOnClose == true): Start() wakes disabled `mita.service` on demand when `mita status` initially fails,
	// and Close() MUST call both `mita stop` and `systemctl stop mita.service` so 0 ports and 0 processes remain.
	managedRunner := &fakeMitaRunner{statusOutput: "proxy status: STOPPED", statusErrOnce: true, liveConfigJSON: `{"users":[]}`, metricsOutput: `{}`}
	eManaged, err := NewEngineWithRunner(core.AttachOptions{BinaryPath: "mita", StopOnClose: true}, core.NewTrafficHook(core.NewUserManager(0)), managedRunner)
	if err != nil {
		t.Fatal(err)
	}
	if err := eManaged.Start(); err != nil {
		t.Fatal(err)
	}
	if err := eManaged.Close(); err != nil {
		t.Fatal(err)
	}
	var sawWake, sawStop, sawSvcStop bool
	for _, c := range managedRunner.calls {
		s := strings.Join(c, " ")
		if s == "systemctl start mita.service" {
			sawWake = true
		}
		if s == "stop" {
			sawStop = true
		}
		if s == "systemctl stop mita.service" {
			sawSvcStop = true
		}
	}
	if !sawWake || !sawStop || !sawSvcStop {
		t.Fatalf("expected managed lifecycle to wake and stop mita.service cleanly, got %v", managedRunner.calls)
	}
}

func TestMitaEgressInjectionRestartsEvenWhenStartSawIdle(t *testing.T) {
	// Reproduces the startup race: Start() observes IDLE before mita auto-starts
	// from stale on-disk mita.conf.pb (old egress port). First sync MUST still
	// run stop+start instead of start/reload fallback.
	cfgPath := filepath.Join(t.TempDir(), "config.generated.json")
	if err := os.WriteFile(cfgPath, []byte(`{"portBindings":[{"portRange":"50301-50308","protocol":"TCP"}],"users":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeMitaRunner{
		statusOutput:  `mita server status is "IDLE"`,
		metricsOutput: `{}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            22095,
			Username:        "sh_static",
			Password:        "sh_secret",
			UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	// Simulate mita auto-starting in the background with stale egress port.
	runner.statusOutput = `mita server status is "RUNNING"`

	u1 := panelapi.User{ID: 1, UUID: "uuid-1"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine first sync: %v", err)
	}
	n := len(runner.calls)
	if n < 2 || strings.Join(runner.calls[n-2], " ") != "stop" || strings.Join(runner.calls[n-1], " ") != "start" {
		t.Fatalf("expected stop+start even when Start() saw IDLE, got %v", runner.calls)
	}

	// Subsequent user change must use zero-downtime reload.
	u2 := panelapi.User{ID: 2, UUID: "uuid-2"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("ApplyEngine second sync: %v", err)
	}
	if got := strings.Join(runner.calls[len(runner.calls)-1], " "); got != "reload" {
		t.Fatalf("expected reload on subsequent user sync, got %q", got)
	}
}

func TestMitaEgressInjectionToleratesStopErrorWhenTrulyStopped(t *testing.T) {
	runner := &fakeMitaRunner{
		statusOutput:   `mita server status is "IDLE"`,
		stopErr:        fmt.Errorf("mita server proxy is not running"),
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		metricsOutput:  `{}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            22095,
			Username:        "sh_u",
			Password:        "sh_p",
			UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("expected stop error to be tolerated when status is IDLE, got %v", err)
	}
	n := len(runner.calls)
	if n < 3 || strings.Join(runner.calls[n-3], " ") != "stop" || strings.Join(runner.calls[n-2], " ") != "status" || strings.Join(runner.calls[n-1], " ") != "start" {
		t.Fatalf("expected stop -> status -> start when truly idle, got %v", runner.calls)
	}
}

func TestMitaEgressInjectionFailsAndRetriesIfStopErrorsWhileRunning(t *testing.T) {
	runner := &fakeMitaRunner{
		statusOutput:   `mita server status is "RUNNING"`,
		stopErr:        fmt.Errorf("temporary uds error"),
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		metricsOutput:  `{}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		EgressProxy: &core.EgressEndpoint{
			Host:            "127.0.0.1",
			Port:            22095,
			Username:        "sh_u",
			Password:        "sh_p",
			UserPassthrough: true,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	u1 := panelapi.User{ID: 1, UUID: "uuid-1"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err == nil {
		t.Fatal("expected error when stop fails while mita is still RUNNING")
	}

	// Clearing the transient error must retry stop+start on the next sync.
	runner.stopErr = nil
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("retry ApplyEngine: %v", err)
	}
	n := len(runner.calls)
	if n < 2 || strings.Join(runner.calls[n-2], " ") != "stop" || strings.Join(runner.calls[n-1], " ") != "start" {
		t.Fatalf("expected retry to run stop+start, got %v", runner.calls)
	}
}
