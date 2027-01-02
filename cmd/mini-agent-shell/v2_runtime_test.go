package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mini-agent-shell/core"
	"mini-agent-shell/panelapi"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func localPort(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	return ln, ln.Addr().(*net.TCPAddr).Port
}
func sshTopology(rev int64, port int) panelapi.SyncResponse {
	return panelapi.SyncResponse{SchemaVersion: 2, TopologyRev: rev, TopologyDigest: fmt.Sprint("digest", rev), UsersRev: "users", Agent: panelapi.SyncAgent{AgentUID: "test"}, Nodes: []panelapi.SyncNode{{NodeType: "ssh", NodeID: "41", Listen: "127.0.0.1", ServerPort: port, OutboundRef: "direct", UserIDs: []int{1}}}, Users: []panelapi.User{{ID: 1, UUID: "sample"}}}
}
func testOptions(t *testing.T, name string) v2Options {
	d, err := core.GetDriver(name)
	must(t, err)
	return v2Options{driver: d, dir: t.TempDir(), token: "sample", uid: "test", url: "http://127.0.0.1:0", every: 40 * time.Millisecond, poll: 20 * time.Millisecond}
}
func panelFixture(t *testing.T, respond func(string, map[string]string, []byte) (int, string, string)) string {
	t.Helper()
	ln, _ := localPort(t)
	done := make(chan struct{})
	t.Cleanup(func() { ln.Close(); <-done })
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				rd := bufio.NewReader(conn)
				line, _ := rd.ReadString('\n')
				h := map[string]string{}
				for {
					s, err := rd.ReadString('\n')
					if err != nil {
						return
					}
					if s == "\r\n" {
						break
					}
					k, v, _ := strings.Cut(s, ":")
					h[strings.ToLower(k)] = strings.TrimSpace(v)
				}
				n, _ := strconv.Atoi(h["content-length"])
				b := make([]byte, n)
				if _, err = io.ReadFull(rd, b); err != nil {
					return
				}
				status, headers, body := respond(strings.TrimSpace(line), h, b)
				fmt.Fprintf(conn, "HTTP/1.1 %d Test\r\n%sContent-Length: %d\r\n\r\n%s", status, headers, len(body), body)
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

const okHeaders = "ETag: \"test\"\r\nX-Panel-Generation: gen\r\nX-Ledger-Recovery-Status: ok\r\nX-Ledger-Committed-Seq: 0\r\n"

func TestP312FallbackAndHotRevocation(t *testing.T) {
	c := testOptions(t, "ssh")
	ln, port := localPort(t)
	busy, blocked := localPort(t)
	defer busy.Close()
	ln.Close()
	good := sshTopology(1, port)
	bad := sshTopology(2, blocked)
	s := panelapi.NewTopologySlotStore(c.dir)
	must(t, s.WriteCandidate(good))
	must(t, s.PromoteCandidate())
	must(t, s.WriteCandidate(bad))
	bad.UsersRev = "revoked"
	bad.Agent.NodeRateMbps = 18
	bad.SyncInterval = 17
	bad.Users = nil
	bad.Nodes[0].UserIDs = []int{}
	b, err := json.Marshal(bad)
	must(t, err)
	c.url = panelFixture(t, func(_ string, h map[string]string, _ []byte) (int, string, string) {
		if h["x-agent-failed-rev"] != "2" || h["x-agent-failed-digest"] != "digest2" || h["x-agent-ssh-pubkeys"] == "" || h["x-agent-rev"] == "2" {
			t.Error("incorrect fallback headers")
		}
		return 200, okHeaders, string(b)
	})
	r, err := newV2(t.Context(), c)
	must(t, err)
	must(t, r.boot(t.Context()))
	defer r.closeData()
	if r.active.TopologyRev != 1 || !r.users.IsActiveOnInbound("ssh-41-in", "1") {
		t.Fatal("did not boot the last-good slot")
	}
	engine := r.engine
	for range 2 {
		restart, err := r.sync(t.Context(), true)
		must(t, err)
		if restart || r.users.IsActive("1") || r.engine != engine || r.syncEvery != 17*time.Second {
			t.Fatal("locked revision restarted or failed to revoke")
		}
	}
	node, _, _, _ := r.users.DirectionalLimiters("")
	if node.Rate() != core.MbpsToBytes(18) {
		t.Fatal("hot rate update lost")
	}
	f, err := s.Failure()
	must(t, err)
	if f == nil || f.FailCount != 1 {
		t.Fatal(f)
	}
	saved, err := s.LastGood()
	must(t, err)
	if saved.TopologyRev != 1 || len(saved.Nodes[0].UserIDs) != 0 {
		t.Fatal("revocations were not durable")
	}
}
func TestP313P316EmptyStartupAndRedeploy(t *testing.T) {
	c := testOptions(t, "ssh")
	s := panelapi.NewTopologySlotStore(c.dir)
	empty := sshTopology(2, 0)
	empty.Nodes = []panelapi.SyncNode{}
	must(t, s.WriteCandidate(empty))
	b, _ := json.Marshal(empty)
	ln, port := localPort(t)
	ln.Close()
	next, _ := json.Marshal(sshTopology(3, port))
	requests := make(chan string, 8)
	count := 0
	c.url = panelFixture(t, func(_ string, h map[string]string, _ []byte) (int, string, string) {
		count++
		requests <- h["x-agent-rev"]
		if count == 1 {
			return 200, okHeaders, string(b)
		}
		if count == 2 {
			return 304, okHeaders, ""
		}
		return 200, okHeaders, string(next)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	code, err := runV2(ctx, c)
	must(t, err)
	if code != 75 || len(requests) != 3 || <-requests != "0" || <-requests != "2" || <-requests != "2" {
		t.Fatal("empty topology exited early or did not acknowledge")
	}
	v, err := s.Candidate()
	must(t, err)
	if v.TopologyRev != 3 {
		t.Fatal(v.TopologyRev)
	}
	old, err := s.LastGood()
	must(t, err)
	if old.TopologyRev != 2 || len(old.Nodes) != 0 {
		t.Fatal("candidate overwrote active slot")
	}
}
func TestP311EmptyTailAnd304Replay(t *testing.T) {
	c := testOptions(t, "ssh")
	v := sshTopology(2, 0)
	v.Nodes = []panelapi.SyncNode{}
	s := panelapi.NewTopologySlotStore(c.dir)
	must(t, s.WriteCandidate(v))
	body, _ := json.Marshal(v)
	i := 0
	calls := make(chan string, 8)
	c.url = panelFixture(t, func(line string, h map[string]string, b []byte) (int, string, string) {
		if strings.HasPrefix(line, "POST ") {
			var p panelapi.TrafficV2Payload
			if json.Unmarshal(b, &p) != nil {
				t.Error("bad push")
			}
			calls <- p.Mode
			receipt, _ := json.Marshal(panelapi.TrafficV2Response{Applied: true, Epoch: p.Epoch, Seq: p.Seq, PanelGeneration: "gen", Result: panelapi.TrafficResult{AcceptedCount: 1}})
			return 200, "", string(receipt)
		}
		i++
		calls <- h["x-agent-rev"]
		switch i {
		case 1:
			return 200, okHeaders, string(body)
		case 2:
			return 304, strings.Replace(okHeaders, "ok", "replay_required", 1), ""
		default:
			return 304, strings.Replace(okHeaders, "Seq: 0", "Seq: 1", 1) + "X-Ledger-Committed-Hash: " + h["x-ledger-payload-hash"] + "\r\n", ""
		}
	})
	r, err := newV2(t.Context(), c)
	must(t, err)
	must(t, r.boot(t.Context()))
	if r.engine != nil || r.proxy != nil {
		t.Fatal("drain started listeners")
	}
	must(t, r.box.Checkpoint(1, panelapi.PendingTraffic{"ssh:41": {1: {1, 2}}}, nil, time.Now(), false))
	for range 4 {
		_, err = r.sync(t.Context(), true)
		must(t, err)
	}
	if len(calls) != 6 {
		t.Fatal(len(calls))
	}
	for _, want := range []string{"0", "normal", "0", "recovery_replay", "0", "2"} {
		if got := <-calls; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

type lifecycleEngine struct {
	hook   *core.TrafficHook
	events []string
	fail   bool
}

func (*lifecycleEngine) Start() error          { return nil }
func (e *lifecycleEngine) Close() error        { e.events = append(e.events, "close"); return nil }
func (*lifecycleEngine) InboundTags() []string { return []string{"ssh-41-in"} }
func (*lifecycleEngine) ApplyUsersByInbound(map[string][]panelapi.User, map[string]map[int]panelapi.User) error {
	return nil
}
func (e *lifecycleEngine) PollStats(context.Context) error {
	e.events = append(e.events, "poll")
	if e.fail {
		return errors.New("stats unavailable")
	}
	e.hook.Storage("ssh-41-in", "1").UpCounter.Add(7)
	return nil
}
func (e *lifecycleEngine) ExportTrackerBaseline() (panelapi.TrackerBaseline, bool) {
	e.events = append(e.events, "export")
	return panelapi.TrackerBaseline{PID: 7, StartTime: 4, Last: map[string][2]int64{"1": {7, 0}}}, true
}
func (*lifecycleEngine) ImportTrackerBaseline(panelapi.TrackerBaseline) {}
func TestP314FinalSampleAndCheckpoint(t *testing.T) {
	for _, name := range []string{"mita", "hysteria", "xray", "ssh"} {
		for _, fail := range []bool{true, false} {
			c := testOptions(t, name)
			r, err := newV2(t.Context(), c)
			must(t, err)
			must(t, r.box.SetPanelGeneration("gen"))
			r.active = sshTopology(1, 1234)
			e := &lifecycleEngine{hook: r.hook, fail: fail}
			r.engine = e
			r.hook.Storage("ssh-41-in", "1").DownCounter.Add(2)
			must(t, r.shutdown())
			o, err := panelapi.OpenOutbox(r.cfg.file, c.uid)
			must(t, err)
			if o.State.Inflight == nil || o.State.LastDurableCheckpointAt.IsZero() {
				t.Fatal("missing frozen checkpoint")
			}
			if name == "ssh" {
				if e.events[0] != "close" {
					t.Fatal(e.events)
				}
				continue
			}
			if strings.Join(e.events, ",") != "poll,export,close" || o.State.FinalSampleFailed != fail || o.State.TrackerBaselines[name].StartTime != 4 {
				t.Fatal(name, e.events)
			}
		}
	}
}
func TestV2BootstrapPersistsAndReusesToken(t *testing.T) {
	t.Setenv("PANEL_TOKEN", "")
	c := testOptions(t, "ssh")
	c.token = ""
	c.bootstrap = "once"
	c.envFile = filepath.Join(c.dir, "env")
	c.url = panelFixture(t, func(line string, _ map[string]string, _ []byte) (int, string, string) {
		if !strings.Contains(line, "/bootstrap") {
			t.Error(line)
		}
		return 200, "", `{"agent_uid":"test","token":"sample","panel_generation":"gen"}`
	})
	_, err := newV2(t.Context(), c)
	must(t, err)
	b, err := os.ReadFile(c.envFile)
	must(t, err)
	if string(b) != "PANEL_TOKEN=sample\n" {
		t.Fatal("missing token")
	}
	c.bootstrap = ""
	r, err := newV2(t.Context(), c)
	must(t, err)
	if r.client.Token != "sample" {
		t.Fatal("env token ignored")
	}
}

func TestP316SignalsDrainBeforeReturning(t *testing.T) {
	for _, sig := range []os.Signal{syscall.SIGHUP, syscall.SIGTERM} {
		c := testOptions(t, "ssh")
		s := panelapi.NewTopologySlotStore(c.dir)
		ln, port := localPort(t)
		ln.Close()
		v := sshTopology(1, port)
		must(t, s.WriteCandidate(v))
		signals := make(chan os.Signal, 1)
		ctx, cancel := signalContext(signals)
		c.url = panelFixture(t, func(_ string, _ map[string]string, _ []byte) (int, string, string) {
			select {
			case signals <- sig:
			default:
			}
			return 503, "", ""
		})
		bounded, stop := context.WithTimeout(ctx, 3*time.Second)
		code, err := runV2(bounded, c)
		stop()
		cancel()
		must(t, err)
		if sig == syscall.SIGHUP && code != 75 || sig == syscall.SIGTERM && code != 0 {
			t.Fatal(code)
		}
		o, err := panelapi.OpenOutbox(filepath.Join(c.dir, "outbox.json"), c.uid)
		must(t, err)
		if o.State.LastDurableCheckpointAt.IsZero() {
			t.Fatal("signal lost checkpoint")
		}
		probe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		must(t, err)
		probe.Close()
	}
}
func TestCandidateDoesNotModifyLastGoodDuringSync(t *testing.T) {
	c := testOptions(t, "ssh")
	ln, port := localPort(t)
	ln.Close()
	v := sshTopology(1, port)
	s := panelapi.NewTopologySlotStore(c.dir)
	must(t, s.WriteCandidate(v))
	next := sshTopology(2, port)
	next.Nodes = []panelapi.SyncNode{}
	next.UsersRev = "changed"
	b, _ := json.Marshal(next)
	c.url = panelFixture(t, func(_ string, _ map[string]string, _ []byte) (int, string, string) { return 200, okHeaders, string(b) })
	r, err := newV2(t.Context(), c)
	must(t, err)
	must(t, r.boot(t.Context()))
	defer r.closeData()
	before, err := os.ReadFile(filepath.Join(c.dir, "topology.last-good.json"))
	must(t, err)
	restart, err := r.sync(t.Context(), true)
	must(t, err)
	after, err := os.ReadFile(filepath.Join(c.dir, "topology.last-good.json"))
	must(t, err)
	if !restart || string(before) != string(after) {
		t.Fatal("candidate changed live slot")
	}
}

func TestP311CurrentTrafficDoesNotStarveAcknowledgement(t *testing.T) {
	c := testOptions(t, "ssh")
	ln, port := localPort(t)
	ln.Close()
	v := sshTopology(3, port)
	must(t, panelapi.NewTopologySlotStore(c.dir).WriteCandidate(v))
	b, _ := json.Marshal(v)
	requests := make(chan string, 2)
	c.url = panelFixture(t, func(line string, h map[string]string, raw []byte) (int, string, string) {
		if strings.HasPrefix(line, "POST ") {
			var p panelapi.TrafficV2Payload
			if json.Unmarshal(raw, &p) != nil || p.TopologyRev != 3 {
				t.Error("wrong current batch")
			}
			receipt, _ := json.Marshal(panelapi.TrafficV2Response{Applied: true, PanelGeneration: "gen", Epoch: p.Epoch, Seq: p.Seq, Result: panelapi.TrafficResult{AcceptedCount: 1}})
			return 200, "", string(receipt)
		}
		requests <- h["x-agent-rev"]
		if h["if-none-match"] == "" {
			return 200, okHeaders, string(b)
		}
		return 304, strings.Replace(okHeaders, "Seq: 0", "Seq: 1", 1) + "X-Ledger-Committed-Hash: " + h["x-ledger-payload-hash"] + "\r\n", ""
	})
	r, err := newV2(t.Context(), c)
	must(t, err)
	must(t, r.boot(t.Context()))
	defer r.closeData()
	for range 2 {
		r.hook.Storage("ssh-41-in", "1").UpCounter.Add(1)
		must(t, r.sample(t.Context(), false))
		restart, err := r.sync(t.Context(), true)
		must(t, err)
		if restart {
			t.Fatal("unexpected restart")
		}
	}
	if len(requests) != 2 || <-requests != "0" || <-requests != "3" || r.box.State.LastAckedSeq != 2 {
		t.Fatal("did not acknowledge current topology under load")
	}
}
func TestP303FailedConflictPollReseedsBeforeCounting(t *testing.T) {
	c := testOptions(t, "mita")
	r, err := newV2(t.Context(), c)
	must(t, err)
	e := &lifecycleEngine{hook: r.hook, fail: true}
	r.engine = e
	r.active = sshTopology(2, 1234)
	r.hook.Storage("ssh-41-in", "1").UpCounter.Add(20)
	must(t, r.box.FlushAndReconcile(t.Context(), nil, panelapi.SyncMeta{LedgerRecoveryStatus: "conflict", PanelGeneration: "gen"}))
	must(t, r.sample(t.Context(), false))
	if !r.reseed || len(r.box.State.Pending) != 0 || len(r.box.State.TrackerBaselines) != 0 {
		t.Fatal("unverified increment escaped conflict reset")
	}
	e.fail = false
	must(t, r.sample(t.Context(), false))
	if r.reseed || len(r.box.State.Pending) != 0 || r.box.State.TrackerBaselines["mita"].PID != 7 {
		t.Fatal("first successful sample was not a baseline")
	}
	must(t, r.sample(t.Context(), false))
	if got := r.box.State.Pending["ssh:41"][1][0]; got != 7 {
		t.Fatal(got)
	}
}

func TestV2GeneratedAndAttachedCommands(t *testing.T) {
	for _, name := range []string{"singbox", "xray", "hysteria", "mita", "ssh"} {
		for _, attach := range []bool{true, false} {
			c := testOptions(t, name)
			c.attach = attach
			c.opts.ConfigPath = filepath.Join(c.dir, "with space.json")
			r, err := newV2(t.Context(), c)
			must(t, err)
			opts := r.cfg.opts
			if attach || name == "mita" || name == "ssh" {
				if opts.HasStartCommand() {
					t.Fatal("unexpected child", name, attach)
				}
				continue
			}
			cmd := opts.StartCommand()
			args := cmd.Args
			if len(args) != 4 || args[2] != "-c" || args[3] != opts.ConfigPath || (name == "hysteria") != (args[1] == "server") {
				t.Fatal("core not bound to generated file", name)
			}
		}
	}
}
func TestV2XraySeparateOutboundAccounting(t *testing.T) {
	c := testOptions(t, "xray")
	c.opts.APIAddr = "127.0.0.1:10085"
	r, err := newV2(t.Context(), c)
	must(t, err)
	v := sshTopology(3, 443)
	v.Nodes[0].NodeType = "vless"
	v.Nodes[0].OutboundRef = "hop"
	v.Nodes[0].VLESS = &panelapi.VLESSConfig{Network: "tcp", Decryption: "none", Reality: &panelapi.RealityConfig{ServerName: "board.example.com", PrivateKey: "sample"}}
	v.Outbounds = map[string]panelapi.OutboundSpec{"hop": {Type: "shadowsocks", Method: "aes-128-gcm", Server: "198.51.100.10", ServerPort: 8388, Password: "sample"}}
	for _, attach := range []bool{false, true} {
		r.cfg.attach = attach
		var plan routingPlan
		b, err := r.render(t.Context(), v, &plan)
		must(t, err)
		var config struct {
			Inbounds []struct{ Protocol string }
			Routing  struct{ Rules []object }
		}
		must(t, json.Unmarshal(b, &config))
		if len(config.Inbounds) != 1 || config.Inbounds[0].Protocol != "vless" || len(config.Routing.Rules) != 0 || strings.Contains(string(b), "198.51.100.10") {
			t.Fatal("outbound leaked into front core", string(b))
		}
		if !useProxy(r.cfg, v) || !dynamicUsers(r.cfg) || len(plan.children) != 0 || plan.defaults["vless-41-in"] != "hop" || plan.routes["hop"] != "ss://aes-128-gcm:sample@198.51.100.10:8388" {
			t.Fatal("missing native ss route", attach, plan.routes)
		}
	}
	// SS-2022 falls back to the sing-box companion while still staying out of the front core.
	v.Outbounds["hop"] = panelapi.OutboundSpec{Type: "shadowsocks", Method: "2022-blake3-aes-128-gcm", Server: "198.51.100.10", ServerPort: 8388, Password: "AAAAAAAAAAAAAAAAAAAAAA=="}
	var plan2022 routingPlan
	b2022, err := r.render(t.Context(), v, &plan2022)
	must(t, err)
	if strings.Contains(string(b2022), "198.51.100.10") || len(plan2022.children) != 1 || !strings.HasPrefix(plan2022.routes["hop"], "socks5://hop:") {
		t.Fatal("missing companion route for ss-2022", plan2022.routes)
	}
}

func TestFallbackUsesLastReceivedRevocationsOffline(t *testing.T) {
	c := testOptions(t, "ssh")
	ln, port := localPort(t)
	busy, blocked := localPort(t)
	defer busy.Close()
	ln.Close()
	s := panelapi.NewTopologySlotStore(c.dir)
	good := sshTopology(1, port)
	bad := sshTopology(2, blocked)
	bad.UsersRev = "revoked"
	bad.Users = nil
	bad.Nodes[0].UserIDs = []int{}
	must(t, s.WriteCandidate(good))
	must(t, s.PromoteCandidate())
	must(t, s.WriteCandidate(bad))
	r, err := newV2(t.Context(), c)
	must(t, err)
	must(t, r.boot(t.Context()))
	defer r.closeData()
	saved, err := s.LastGood()
	must(t, err)
	if r.engine == nil || r.users.IsActive("1") || saved.TopologyRev != 1 || saved.Nodes[0].ServerPort != port || len(saved.Nodes[0].UserIDs) != 0 {
		t.Fatal("failed candidate restored revoked access")
	}
}
func TestProbeWaitsForUnboundDatagramPort(t *testing.T) {
	c := testOptions(t, "hysteria")
	sock, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(t, err)
	port := sock.LocalAddr().(*net.UDPAddr).Port
	sock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	v := sshTopology(3, port)
	v.Nodes[0].NodeType = "hysteria"
	v.Nodes[0].Hysteria = &panelapi.HysteriaConfig{Version: 2}
	if err := probeListeners(ctx, c, v); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

type drainingEngine struct {
	*lifecycleEngine
	withdrawn bool
}

func (e *drainingEngine) ApplyUsersByInboundContext(_ context.Context, next map[string][]panelapi.User, old map[string]map[int]panelapi.User) error {
	e.withdrawn = len(next["ssh-41-in"]) == 0 && old["ssh-41-in"][1].ID == 1
	e.events = append(e.events, "withdraw")
	return nil
}
func TestP314AttachedHandoffSamplesBeforeAndAfterRevocation(t *testing.T) {
	c := testOptions(t, "mita")
	c.attach = true
	r, err := newV2(t.Context(), c)
	must(t, err)
	must(t, r.box.SetPanelGeneration("gen"))
	r.active = sshTopology(1, 1234)
	r.transition = true
	users, err := r.active.ResolveUsersByInbound()
	must(t, err)
	must(t, r.users.ApplyEngineByInbound(nil, users))
	e := &drainingEngine{lifecycleEngine: &lifecycleEngine{hook: r.hook}}
	r.engine = e
	must(t, r.shutdown())
	if !e.withdrawn || strings.Join(e.events, ",") != "poll,export,withdraw,poll,export,close" {
		t.Fatal(e.events)
	}
	o, err := panelapi.OpenOutbox(r.cfg.file, c.uid)
	must(t, err)
	var p panelapi.TrafficV2Payload
	must(t, json.Unmarshal(o.State.Inflight.RawPayload, &p))
	if len(p.Items) != 1 || p.Items[0].U != 14 {
		t.Fatal("tail sample missing")
	}
}

func TestSameRevDigestDriftFailureOmitsFailedRevHeader(t *testing.T) {
	c := testOptions(t, "ssh")
	r, err := newV2(t.Context(), c)
	must(t, err)
	r.box.State.AckedTopologyRev = 11
	r.active = sshTopology(11, 2222)
	r.active.TopologyDigest = "td_old"

	// Record a failure on the same already-acked rev (different digest after panel upgrade).
	drifted := sshTopology(11, 2222)
	drifted.TopologyDigest = "td_new"
	must(t, r.slots.RecordFailure(drifted, "configuration, startup or health probe failed"))

	q, err := r.request()
	must(t, err)
	if q.AgentFailedRev != 0 || q.AgentFailedDigest != "" {
		t.Fatalf("expected same-rev failure lock to omit X-Agent-Failed-Rev header, got rev=%d digest=%q", q.AgentFailedRev, q.AgentFailedDigest)
	}

	// Failure on a strictly newer rev must still be attested on the wire.
	newer := sshTopology(12, 2222)
	newer.TopologyDigest = "td_rev12"
	must(t, r.slots.RecordFailure(newer, "configuration, startup or health probe failed"))
	q2, err := r.request()
	must(t, err)
	if q2.AgentFailedRev != 12 || q2.AgentFailedDigest != "td_rev12" {
		t.Fatalf("expected newer-rev failure lock to report X-Agent-Failed-Rev=12, got rev=%d digest=%q", q2.AgentFailedRev, q2.AgentFailedDigest)
	}
}
