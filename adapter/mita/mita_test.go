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
	metricsErr     error
	onStart        func(*fakeMitaRunner)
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
		if f.metricsErr != nil {
			return nil, nil, f.metricsErr
		}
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
	case cmd == "start":
		if f.onStart != nil {
			f.onStart(f)
		}
		return []byte("ok"), nil, nil
	case cmd == "reload":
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
	if n < 3 || strings.Join(runner.calls[n-3], " ") != "stop" || strings.Join(runner.calls[n-2], " ") != "start" || strings.Join(runner.calls[n-1], " ") != "get metrics" {
		t.Fatalf("expected one-time stop+start+get metrics for egress change, got %v", runner.calls)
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
	if n < 4 || strings.Join(runner.calls[n-4], " ") != "get metrics" || runner.calls[n-3][0] != "stop" || runner.calls[n-2][0] != "start" || strings.Join(runner.calls[n-1], " ") != "get metrics" {
		t.Fatal(runner.calls)
	}
	if e.tracker.ExportBaseline()["1"][0] != 13 || hook.SnapshotDelta()["mieru-in"]["1"][0] != 3 {
		t.Fatal("lost final sample or dropped preserved baseline")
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

func TestMitaEgressRestartPreservesCumulativeMetricsNoDoubleBilling(t *testing.T) {
	userUUID := "uuid-persist-1"
	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		metricsOutput:  `{"users": {"` + userUUID + `": {"UploadBytes": 200000, "DownloadBytes": 500000}}}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		InboundTag: "mieru-in",
		EgressProxy: &core.EgressEndpoint{
			Host:     "127.0.0.1",
			Port:     18081,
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
	defer engine.Close()

	// Genuine pre-stop increment (+1000 up, +2000 down).
	runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 201000, "DownloadBytes": 502000}}}`
	u1 := panelapi.User{ID: 101, UUID: userUUID}
	// Mirror v2_runtime.start(): identities are registered before the engine
	// apply so the pre-stop sample resolves.
	if err := userMgr.ApplyEngineByInbound(nil, map[string][]panelapi.User{"mieru-in": {u1}}); err != nil {
		t.Fatal(err)
	}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatal(err)
	}

	// Pre-stop PollStats billed [1000, 2000]; commit it.
	deltaPre := hook.SnapshotDelta()
	if got := deltaPre["mieru-in"]["101"]; got != [2]int64{1000, 2000} {
		t.Fatalf("pre-stop delta = %v, want [1000 2000]", got)
	}
	hook.CommitSnapshot(deltaPre)

	// Immediate PollStats after mita stop+start with unchanged cumulative counters
	// must bill ZERO duplicate bytes.
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 duplicate bytes after egress restart, got %v", snap)
	}

	// Subsequent genuine post-restart traffic (+500 up, +1500 down) is billed accurately.
	runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 201500, "DownloadBytes": 503500}}}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	deltaPost := hook.SnapshotDelta()
	if got := deltaPost["mieru-in"]["101"]; got != [2]int64{500, 1500} {
		t.Fatalf("post-restart delta = %v, want [500 1500]", got)
	}
}

func TestMitaEgressRestartHandlesResetCountersNoLostBytes(t *testing.T) {
	t.Run("reset_to_zero_then_exceeds_old_baseline", func(t *testing.T) {
		userUUID := "uuid-reset-zero"
		runner := &fakeMitaRunner{
			statusOutput:   "proxy status: RUNNING",
			liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
			metricsOutput:  `{"users": {"` + userUUID + `": {"UploadBytes": 100, "DownloadBytes": 200}}}`,
			onStart: func(f *fakeMitaRunner) {
				f.metricsOutput = `{"users": {}}`
			},
		}
		userMgr := core.NewUserManager(0)
		hook := core.NewTrafficHook(userMgr)
		engine, err := NewEngineWithRunner(core.AttachOptions{
			BinaryPath: "mita",
			InboundTag: "mieru-in",
			EgressProxy: &core.EgressEndpoint{
				Host: "127.0.0.1",
				Port: 18082,
			},
		}, hook, runner)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Start(); err != nil {
			t.Fatal(err)
		}
		defer engine.Close()

		u1 := panelapi.User{ID: 102, UUID: userUUID}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatal(err)
		}
		hook.CommitSnapshot(hook.SnapshotDelta())

		// Post-restart traffic exceeds the old pre-restart [100, 200] baseline;
		// because ResetOnRestart cleared the wiped key, ALL [150, 250] must be billed.
		runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 150, "DownloadBytes": 250}}}`
		if err := engine.PollStats(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := hook.SnapshotDelta()["mieru-in"]["102"]; got != [2]int64{150, 250} {
			t.Fatalf("post-reset delta = %v, want [150 250]", got)
		}
	})

	t.Run("reset_to_smaller_nonzero_values", func(t *testing.T) {
		userUUID := "uuid-reset-small"
		runner := &fakeMitaRunner{
			statusOutput:   "proxy status: RUNNING",
			liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
			metricsOutput:  `{"users": {"` + userUUID + `": {"UploadBytes": 5000, "DownloadBytes": 9000}}}`,
			onStart: func(f *fakeMitaRunner) {
				f.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 50, "DownloadBytes": 80}}}`
			},
		}
		userMgr := core.NewUserManager(0)
		hook := core.NewTrafficHook(userMgr)
		engine, err := NewEngineWithRunner(core.AttachOptions{
			BinaryPath: "mita",
			InboundTag: "mieru-in",
			EgressProxy: &core.EgressEndpoint{
				Host: "127.0.0.1",
				Port: 18083,
			},
		}, hook, runner)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Start(); err != nil {
			t.Fatal(err)
		}
		defer engine.Close()

		u1 := panelapi.User{ID: 103, UUID: userUUID}
		if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
			t.Fatal(err)
		}
		hook.CommitSnapshot(hook.SnapshotDelta())

		if err := engine.PollStats(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := hook.SnapshotDelta()["mieru-in"]["103"]; got != [2]int64{50, 80} {
			t.Fatalf("post-reset smaller delta = %v, want [50 80]", got)
		}
	})
}

func TestMitaEgressRestartPreservesBaselineOnPostStartMetricsError(t *testing.T) {
	userUUID := "uuid-transient-err"
	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		metricsOutput:  `{"users": {"` + userUUID + `": {"UploadBytes": 200000, "DownloadBytes": 500000}}}`,
		onStart: func(f *fakeMitaRunner) {
			f.metricsErr = fmt.Errorf("transient uds error")
		},
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		InboundTag: "mieru-in",
		EgressProxy: &core.EgressEndpoint{
			Host: "127.0.0.1",
			Port: 18084,
		},
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	u1 := panelapi.User{ID: 104, UUID: userUUID}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine should tolerate post-start metrics error, got: %v", err)
	}
	if got := engine.tracker.ExportBaseline()[userUUID]; got != [2]int64{200000, 500000} {
		t.Fatalf("baseline = %v, want preserved [200000 500000]", got)
	}

	// Recover from transient error: cumulative counters unchanged -> 0 bytes billed.
	runner.metricsErr = nil
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 duplicate bytes after transient metrics error, got %v", snap)
	}

	// Genuine increment (+400 up, +800 down) is billed accurately.
	runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 200400, "DownloadBytes": 500800}}}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := hook.SnapshotDelta()["mieru-in"]["104"]; got != [2]int64{400, 800} {
		t.Fatalf("post-recovery delta = %v, want [400 800]", got)
	}
}

func TestMitaImportTrackerBaselineWithEgressRestartAndPollStats(t *testing.T) {
	userUUID := "uuid-restart-window"
	for _, tc := range []struct {
		name         string
		statusOutput string
	}{
		{name: "proxy_running", statusOutput: "proxy status: RUNNING"},
		{name: "proxy_idle", statusOutput: `mita server status is "IDLE"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// During shell restart, mita kept running with the same PID/StartTime and
			// accrued +1200 up / +3400 down on top of the persisted [100000, 250000] baseline.
			runner := &fakeMitaRunner{
				statusOutput:   tc.statusOutput,
				liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
				metricsOutput:  `{"users": {"` + userUUID + `": {"UploadBytes": 101200, "DownloadBytes": 253400}}}`,
			}
			userMgr := core.NewUserManager(0)
			hook := core.NewTrafficHook(userMgr)
			engine, err := NewEngineWithRunner(core.AttachOptions{
				BinaryPath: "mita",
				InboundTag: "mieru-in",
				EgressProxy: &core.EgressEndpoint{
					Host: "127.0.0.1",
					Port: 18085,
				},
			}, hook, runner)
			if err != nil {
				t.Fatal(err)
			}
			engine.procIDFn = func() (int, uint64) { return 4242, 987654 }

			// Mirror v2_runtime.go start() sequence:
			// 1. engine.Start() (seeds current metrics & sets needEgressRestart=true)
			if err := engine.Start(); err != nil {
				t.Fatal(err)
			}
			defer engine.Close()

			// 2. ImportTrackerBaseline with matching PID & StartTime from outbox.json
			engine.ImportTrackerBaseline(panelapi.TrackerBaseline{
				PID:       4242,
				StartTime: 987654,
				Last: map[string][2]int64{
					userUUID: {100000, 250000},
				},
			})

			// 3. ApplyEngine (pre-populate identities as v2_runtime.go does, then apply)
			u1 := panelapi.User{ID: 105, UUID: userUUID}
			if err := userMgr.ApplyEngineByInbound(nil, map[string][]panelapi.User{"mieru-in": {u1}}); err != nil {
				t.Fatal(err)
			}
			if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{"mieru-in": {u1}}); err != nil {
				t.Fatal(err)
			}

			// 4. Initial post-start PollStats (v2_runtime.go:745)
			if err := engine.PollStats(context.Background()); err != nil {
				t.Fatal(err)
			}

			// Only the [1200, 3400] accrued during restart is billed; lifetime [100000, 250000] is NOT double-billed!
			delta1 := hook.SnapshotDelta()
			if got := delta1["mieru-in"]["105"]; got != [2]int64{1200, 3400} {
				t.Fatalf("delta1 = %v, want [1200 3400]", got)
			}
			hook.CommitSnapshot(delta1)

			// 5. Subsequent poll with unchanged counters -> 0 bytes; then +300/+600 -> [300, 600].
			if err := engine.PollStats(context.Background()); err != nil {
				t.Fatal(err)
			}
			if snap := hook.SnapshotDelta(); len(snap) != 0 {
				t.Fatalf("expected 0 delta on idle poll, got %v", snap)
			}
			runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 101500, "DownloadBytes": 254000}}}`
			if err := engine.PollStats(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := hook.SnapshotDelta()["mieru-in"]["105"]; got != [2]int64{300, 600} {
				t.Fatalf("delta2 = %v, want [300 600]", got)
			}
		})
	}
}

func TestMarshalMitaConfigIRBase64TrafficPatternAndCoreOverrideMerge(t *testing.T) {
	cfg := panelapi.NodeConfig{
		Protocol:       "mieru",
		ListenIP:       "0.0.0.0",
		ServerPort:     10101,
		TrafficPattern: "MgIIAg==",
		PortBindings: []panelapi.MieruPortBinding{
			{PortRange: "10101-10108", Protocol: "TCP"},
		},
		MTU: 1400,
		CoreOverride: map[string]any{
			"dns": map[string]any{"dualStack": "PREFER_IPv4"},
			"trafficPattern": map[string]any{
				"padding": map[string]any{
					"maxMiddlePaddingLen": 0,
					"maxEndPaddingLen":    0,
				},
			},
		},
	}
	ir, err := core.BuildSingleNodeIR(cfg, core.XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "mita.json")})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatalf("MarshalConfig: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	tp, _ := m["trafficPattern"].(map[string]any)
	le, _ := tp["lowEntropy"].(map[string]any)
	pad, _ := tp["padding"].(map[string]any)
	dns, _ := m["dns"].(map[string]any)
	if le["mode"] != "LOW_ENTROPY_MODE_40" {
		t.Fatalf("expected lowEntropy.mode=LOW_ENTROPY_MODE_40, got %#v", tp)
	}
	if pad["maxMiddlePaddingLen"] != float64(0) || pad["maxEndPaddingLen"] != float64(0) {
		t.Fatalf("expected core_override padding merged with base64 traffic_pattern, got %#v", tp)
	}
	if dns["dualStack"] != "PREFER_IPv4" {
		t.Fatalf("expected dns dualStack preserved, got %#v", dns)
	}

	// Invalid Base64 traffic_pattern must fail closed instead of silently dropping.
	cfg.TrafficPattern = "not-base64!!!"
	irBad, err := core.BuildSingleNodeIR(cfg, core.XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "mita-bad.json")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDriver().MarshalConfig(irBad); err == nil {
		t.Fatal("expected MarshalConfig to reject invalid base64 traffic_pattern")
	}

	// Post-DeepMerge semantic violation (Base64 nonce.minLen=8 + core_override nonce.maxLen=4) must fail closed.
	cfgMergeBad := cfg
	cfgMergeBad.TrafficPattern = "IgIYCA=="
	cfgMergeBad.CoreOverride = map[string]any{
		"trafficPattern": map[string]any{
			"nonce": map[string]any{"maxLen": 4},
		},
	}
	irMergeBad, err := core.BuildSingleNodeIR(cfgMergeBad, core.XboardGenerateOptions{Out: filepath.Join(t.TempDir(), "mita-merge-bad.json")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDriver().MarshalConfig(irMergeBad); err == nil {
		t.Fatal("expected MarshalConfig to reject invalid post-DeepMerge trafficPattern (minLen > maxLen)")
	}
}

func TestMitaConfigFileTrafficPatternChangeForcesRestartWithoutEgress(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.generated.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
		"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
		"users": []
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeMitaRunner{
		statusOutput: "proxy status: RUNNING",
		liveConfigJSON: `{
			"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
			"users": [{"name": "old", "password": "old"}]
		}`,
		metricsOutput: `{}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	u1 := panelapi.User{ID: 1, UUID: "uuid-1"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine first sync: %v", err)
	}
	n := len(runner.calls)
	if n < 3 || strings.Join(runner.calls[n-3], " ") != "stop" || strings.Join(runner.calls[n-2], " ") != "start" || strings.Join(runner.calls[n-1], " ") != "get metrics" {
		t.Fatalf("expected stop+start when trafficPattern differs from live config, got %v", runner.calls)
	}

	// Subsequent user-only sync still uses zero-downtime reload.
	u2 := panelapi.User{ID: 2, UUID: "uuid-2"}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1, u2}); err != nil {
		t.Fatalf("ApplyEngine second sync: %v", err)
	}
	if got := strings.Join(runner.calls[len(runner.calls)-1], " "); got != "reload" {
		t.Fatalf("expected reload on subsequent user-only sync, got %q", got)
	}
}

func TestMitaConfigFileMatchingLiveConfigUsesReloadWithoutEgress(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.generated.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
		"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
		"users": []
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &fakeMitaRunner{
		statusOutput: "proxy status: RUNNING",
		liveConfigJSON: `{
			"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
			"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
			"users": [{"name": "old", "password": "old"}]
		}`,
		metricsOutput: `{}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("ApplyEngine: %v", err)
	}
	if got := strings.Join(runner.calls[len(runner.calls)-1], " "); got != "reload" {
		t.Fatalf("expected reload when non-user config matches live mita, got %v", runner.calls)
	}
}

func TestMitaPendingRestartSurvivesCrashAfterReplaceConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.generated.json")
	cfgB := `{
		"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
		"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
		"users": []
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgB), 0o600); err != nil {
		t.Fatal(err)
	}

	// Engine 1: live disk config is A (no trafficPattern), stop fails AFTER replace config wrote B to disk.
	runner1 := &fakeMitaRunner{
		statusOutput: "proxy status: RUNNING",
		liveConfigJSON: `{
			"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
			"users": [{"name": "old", "password": "old"}]
		}`,
		stopErr:       fmt.Errorf("transient stop failure"),
		metricsOutput: `{}`,
	}
	userMgr1 := core.NewUserManager(0)
	engine1, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, core.NewTrafficHook(userMgr1), runner1)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine1.Start(); err != nil {
		t.Fatal(err)
	}
	if err := userMgr1.ApplyEngine(engine1, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err == nil {
		t.Fatal("expected error when stop fails after replace config")
	}

	// Engine 2 (simulating process restart): `mita describe config` now returns B from disk,
	// even though in-memory mita proxy is still running A! Pending marker MUST force stop+start.
	runner2 := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: cfgB,
		metricsOutput:  `{}`,
	}
	userMgr2 := core.NewUserManager(0)
	engine2, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, core.NewTrafficHook(userMgr2), runner2)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine2.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine2.Close()
	if err := userMgr2.ApplyEngine(engine2, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("Engine 2 ApplyEngine: %v", err)
	}
	n := len(runner2.calls)
	if n < 3 || strings.Join(runner2.calls[n-3], " ") != "stop" || strings.Join(runner2.calls[n-2], " ") != "start" {
		t.Fatalf("expected Engine 2 to complete stop+start due to pending restart marker, got %v", runner2.calls)
	}

	// Engine 3 (after clean restart): pending marker is cleared and disk matches -> zero-downtime reload.
	runner3 := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: cfgB,
		metricsOutput:  `{}`,
	}
	userMgr3 := core.NewUserManager(0)
	engine3, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, core.NewTrafficHook(userMgr3), runner3)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine3.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine3.Close()
	if err := userMgr3.ApplyEngine(engine3, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("Engine 3 ApplyEngine: %v", err)
	}
	if got := strings.Join(runner3.calls[len(runner3.calls)-1], " "); got != "reload" {
		t.Fatalf("expected Engine 3 to use reload once pending marker cleared, got %v", runner3.calls)
	}
}

func TestMitaConfigFileIdleRaceForcesRestartWithoutEgress(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.generated.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
		"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
		"users": []
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &fakeMitaRunner{
		statusOutput:  `mita server status is "IDLE"`,
		metricsOutput: `{}`,
	}
	userMgr := core.NewUserManager(0)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, core.NewTrafficHook(userMgr), runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	// Simulate mita auto-starting in background with stale on-disk config before first sync.
	runner.statusOutput = `mita server status is "RUNNING"`
	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("ApplyEngine: %v", err)
	}
	n := len(runner.calls)
	if n < 3 || strings.Join(runner.calls[n-3], " ") != "stop" || strings.Join(runner.calls[n-2], " ") != "start" {
		t.Fatalf("expected stop+start even without egress when Start observed IDLE, got %v", runner.calls)
	}
}

func TestMitaImportTrackerBaselineDaemonPIDChangeDoesNotDoubleBillRestoredMetrics(t *testing.T) {
	userUUID := "uuid-metrics-pb"
	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		// New mita daemon PID restored 100000/250000 lifetime bytes from metrics.pb.
		metricsOutput: `{"users": {"` + userUUID + `": {"UploadBytes": 100000, "DownloadBytes": 250000}}}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		InboundTag: "mieru-in",
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	// Different PID/StartTime than outbox baseline below.
	engine.procIDFn = func() (int, uint64) { return 9001, 555555 }
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	engine.ImportTrackerBaseline(panelapi.TrackerBaseline{
		PID:       4242,
		StartTime: 111111,
		Last:      map[string][2]int64{userUUID: {100000, 250000}},
	})

	u1 := panelapi.User{ID: 106, UUID: userUUID}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{"mieru-in": {u1}}); err != nil {
		t.Fatal(err)
	}
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected 0 duplicate bytes when new daemon restored metrics.pb, got %v", snap)
	}
	runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 100700, "DownloadBytes": 251300}}}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := hook.SnapshotDelta()["mieru-in"]["106"]; got != [2]int64{700, 1300} {
		t.Fatalf("subsequent delta = %v, want [700 1300]", got)
	}
}

func TestMitaPendingRestartMarkerFailureAbortsBeforeReplaceConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.generated.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
		"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
		"users": []
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Create a directory at the marker path so os.WriteFile fails deterministically across OSes.
	if err := os.Mkdir(cfgPath+".mita-restart-pending", 0o700); err != nil {
		t.Fatal(err)
	}

	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}], "users": []}`,
		metricsOutput:  `{}`,
	}
	userMgr := core.NewUserManager(0)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}, core.NewTrafficHook(userMgr), runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	if err := userMgr.ApplyEngine(engine, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err == nil {
		t.Fatal("expected error when pending restart marker cannot be persisted")
	}
	if runner.lastReplaced != nil {
		t.Fatalf("replace config must not be invoked when marker persistence fails, calls=%v", runner.calls)
	}
}

func TestMitaInitialStartMetricsErrorDefersSeedToFirstPollNoDoubleBill(t *testing.T) {
	userUUID := "uuid-deferred-seed"
	runner := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		metricsErr:     fmt.Errorf("transient uds error during Start"),
		metricsOutput:  `{"users": {"` + userUUID + `": {"UploadBytes": 100000, "DownloadBytes": 250000}}}`,
	}
	userMgr := core.NewUserManager(0)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath: "mita",
		InboundTag: "mieru-in",
	}, hook, runner)
	if err != nil {
		t.Fatal(err)
	}
	engine.procIDFn = func() (int, uint64) { return 9002, 777777 }
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	// Different daemon PID than stored baseline -> cannot import old baseline.
	engine.ImportTrackerBaseline(panelapi.TrackerBaseline{
		PID:       4242,
		StartTime: 111111,
		Last:      map[string][2]int64{userUUID: {100000, 250000}},
	})
	u1 := panelapi.User{ID: 107, UUID: userUUID}
	if err := userMgr.ApplyEngineByInbound(engine, map[string][]panelapi.User{"mieru-in": {u1}}); err != nil {
		t.Fatal(err)
	}

	// Metrics endpoint recovers: first PollStats must Seed (0 duplicate bytes billed).
	runner.metricsErr = nil
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snap := hook.SnapshotDelta(); len(snap) != 0 {
		t.Fatalf("expected first PollStats after failed Start seed to bill 0 duplicate bytes, got %v", snap)
	}

	// Next PollStats bills only the genuine delta.
	runner.metricsOutput = `{"users": {"` + userUUID + `": {"UploadBytes": 100400, "DownloadBytes": 250900}}}`
	if err := engine.PollStats(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := hook.SnapshotDelta()["mieru-in"]["107"]; got != [2]int64{400, 900} {
		t.Fatalf("delta after deferred seed = %v, want [400 900]", got)
	}
}

func TestMitaPureAttachEgressCrashAfterReplaceRecoversPendingRestart(t *testing.T) {
	// Isolate pure-attach marker inside temp dir via MITA_CONFIG_FILE (ConfigPath is empty).
	t.Setenv("MITA_CONFIG_FILE", filepath.Join(t.TempDir(), "mita.conf.pb"))
	ep := &core.EgressEndpoint{
		Host:            "127.0.0.1",
		Port:            23456,
		Username:        "sh_u",
		Password:        "sh_p",
		UserPassthrough: true,
	}

	// Engine 1 (pure attach, no -config): live disk has no egress; replace succeeds, then stop fails.
	runner1 := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"port": 20000, "protocol": "TCP"}], "users": []}`,
		stopErr:        fmt.Errorf("transient stop failure"),
		metricsOutput:  `{}`,
	}
	userMgr1 := core.NewUserManager(0)
	engine1, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath:  "mita",
		EgressProxy: ep,
	}, core.NewTrafficHook(userMgr1), runner1)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine1.Start(); err != nil {
		t.Fatal(err)
	}
	if err := userMgr1.ApplyEngine(engine1, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err == nil {
		t.Fatal("expected error when stop fails after replace config")
	}
	diskAfterReplace, err := json.Marshal(runner1.lastReplaced)
	if err != nil {
		t.Fatal(err)
	}

	// Engine 2 (simulating restart in pure attach mode): disk ALREADY contains the injected egress,
	// so injectEgressProxy returns false; pending marker MUST still force stop+start.
	runner2 := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: string(diskAfterReplace),
		metricsOutput:  `{}`,
	}
	userMgr2 := core.NewUserManager(0)
	engine2, err := NewEngineWithRunner(core.AttachOptions{
		BinaryPath:  "mita",
		EgressProxy: ep,
	}, core.NewTrafficHook(userMgr2), runner2)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine2.Start(); err != nil {
		t.Fatal(err)
	}
	defer engine2.Close()
	if err := userMgr2.ApplyEngine(engine2, []panelapi.User{{ID: 1, UUID: "uuid-1"}}); err != nil {
		t.Fatalf("Engine 2 ApplyEngine: %v", err)
	}
	n := len(runner2.calls)
	if n < 2 || strings.Join(runner2.calls[n-2], " ") != "stop" || strings.Join(runner2.calls[n-1], " ") != "start" {
		t.Fatalf("expected Engine 2 in pure attach mode to complete stop+start via pending marker, got %v", runner2.calls)
	}
}

func TestMitaPendingRestartMarkerFallsBackOnReadOnlyPrimary(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server_config.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
		"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
		"users": []
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := core.AttachOptions{
		BinaryPath: "mita",
		ConfigPath: cfgPath,
	}
	userMgr := core.NewUserManager(0)
	runner1 := &fakeMitaRunner{
		statusOutput:   "proxy status: RUNNING",
		liveConfigJSON: `{"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}], "users": []}`,
		metricsOutput:  `{}`,
		stopErr:        fmt.Errorf("simulated crash before stop"),
	}
	eng1, err := NewEngineWithRunner(opts, core.NewTrafficHook(userMgr), runner1)
	if err != nil {
		t.Fatal(err)
	}
	primary, fallback := eng1.pendingRestartMarkerPaths()
	t.Cleanup(func() { _ = os.Remove(fallback) })
	eng1.markerWriteFn = func(path string, data []byte, perm os.FileMode) error {
		if path == primary {
			return fmt.Errorf("read-only /etc: %w", os.ErrPermission)
		}
		return os.WriteFile(path, data, perm)
	}

	if err := eng1.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := eng1.ApplyUsersByInbound(map[string][]panelapi.User{
		"mieru-in": {{ID: 1, UUID: "u1"}},
	}, nil); err == nil {
		t.Fatal("expected simulated stop error")
	}
	if _, err := os.Stat(fallback); err != nil {
		t.Fatalf("expected fallback temp marker to be written on read-only primary, got %v", err)
	}

	// Next Engine must detect fallback marker even when liveConfigJSON already matches baseConfig.
	runner2 := &fakeMitaRunner{
		statusOutput: "proxy status: RUNNING",
		liveConfigJSON: `{
			"portBindings": [{"portRange": "20000-20005", "protocol": "TCP"}],
			"trafficPattern": {"lowEntropy": {"mode": "LOW_ENTROPY_MODE_40"}},
			"users": []
		}`,
		metricsOutput: `{}`,
	}
	eng2, err := NewEngineWithRunner(opts, core.NewTrafficHook(userMgr), runner2)
	if err != nil {
		t.Fatal(err)
	}
	eng2.markerWriteFn = eng1.markerWriteFn
	if err := eng2.Start(); err != nil {
		t.Fatalf("Engine 2 Start: %v", err)
	}
	if err := eng2.ApplyUsersByInbound(map[string][]panelapi.User{
		"mieru-in": {{ID: 1, UUID: "u1"}},
	}, nil); err != nil {
		t.Fatalf("Engine 2 ApplyUsersByInbound: %v", err)
	}
	sawStopStart := false
	for i := 0; i+1 < len(runner2.calls); i++ {
		if strings.Join(runner2.calls[i], " ") == "stop" && strings.Join(runner2.calls[i+1], " ") == "start" {
			sawStopStart = true
			break
		}
	}
	if !sawStopStart {
		t.Fatalf("expected Engine 2 to complete stop+start via fallback marker, got %v", runner2.calls)
	}
	if _, err := os.Stat(fallback); !os.IsNotExist(err) {
		t.Fatalf("expected fallback marker to be cleared after successful restart, got %v", err)
	}
}
