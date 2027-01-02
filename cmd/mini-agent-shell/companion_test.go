package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mini-agent-shell/panelapi"
)

func companionTopology() panelapi.SyncResponse {
	v := sshTopology(3, 443)
	const uuid = "ff96a71d-b182-4b55-892f-d3b47c66dc54"
	v.Outbounds = map[string]panelapi.OutboundSpec{
		"main":   {Type: "socks5", ID: 20, Server: "127.0.0.1", ServerPort: 1090, Username: "x", Password: "p@ss"},
		"ss":     {Type: "ss", ID: 21, Server: "192.0.2.2", ServerPort: 9000, Method: "aes-128-gcm", Password: "pw"},
		"ss2022": {Type: "ss", ID: 29, Server: "exit.example.com", ServerPort: 9002, Method: "2022-blake3-aes-128-gcm", Password: "AAAAAAAAAAAAAAAAAAAAAA=="},
		"vless":  {Type: "vless", ID: 22, Server: "192.0.2.3", ServerPort: 443, UUID: uuid, Security: "reality", Flow: "xtls-rprx-vision", ServerName: "example.com", PublicKey: "BLaWO8KGZfcKYH6TNMIJw2i23US_FNeX0RMfaQJlryE", ShortID: "ab09"},
		"hy":     {Type: "hy2", ID: 23, Server: "192.0.2.4", ServerPort: 443, Password: "secret", UpMbps: 40, DownMbps: 70, Obfs: "salamander", ObfsPassword: "pw", ServerName: "example.org"},
		"tr":     {Type: "trojan", ID: 24, Server: "192.0.2.5", ServerPort: 443, Password: "pw", Security: "tls", ALPN: []string{"h2"}, Network: "grpc", ServiceName: "service"},
		"at":     {Type: "anytls", ID: 25, Server: "192.0.2.6", ServerPort: 443, Password: "pw", AllowInsecure: true},
		"vm":     {Type: "vmess", ID: 26, Server: "192.0.2.7", ServerPort: 443, UUID: uuid, Cipher: "aes-128-gcm", Security: "tls", Network: "ws", Host: "web.example.org", Path: "/abc"},
		"tuic":   {Type: "tuic", ID: 27, Server: "192.0.2.8", ServerPort: 443, UUID: uuid, Password: "pw"},
		"client": {Type: "mieru", ID: 28, Server: "192.0.2.9", Username: "user", Password: "pw", MTU: 1350, Multiplex: "low", TrafficPattern: "MgIIAg==", PortBindings: []panelapi.MieruPortBinding{{PortRange: "9100-9102", Protocol: "udp"}, {Port: 9010, Protocol: "TCP"}}},
		"unused": {Type: "mieru", ServerPort: 9001},
	}
	v.Nodes[0].OutboundRef = "main"
	v.Nodes[0].ExtraOutbounds = []string{"ss", "ss2022", "vless", "hy", "tr", "at", "vm", "tuic", "client", "ss", "direct"}
	return v
}

func TestCompanionMux(t *testing.T) {
	v := companionTopology()
	v.Nodes = append(v.Nodes, panelapi.SyncNode{NodeID: "42", NodeType: "ssh", OutboundRef: "ss", ExtraOutbounds: []string{"client", "other"}})
	v.Outbounds["other"] = panelapi.OutboundSpec{Type: "mieru", Server: "example.org", ServerPort: 7001, Username: "a", Password: "b"}
	var p routingPlan
	must(t, p.prepare(v))
	if len(p.children) != 3 || p.routes["direct"] != "direct" || p.routes["unused"] != "" || p.routes["main"] != "socks5://x:p%40ss@127.0.0.1:1090" {
		t.Fatal("incorrect grouping", p.routes)
	}
	// Classic SS AEAD without plugin runs natively in egress (no companion hop).
	if p.routes["ss"] != "ss://aes-128-gcm:pw@192.0.2.2:9000" {
		t.Fatalf("expected native ss:// route for aes-128-gcm, got %q", p.routes["ss"])
	}
	box := p.children[0]
	in := box.config["inbounds"].([]object)
	if box.name != "singbox" || len(in) != 1 || in[0]["listen"] != "127.0.0.1" || in[0]["type"] != "socks" || in[0]["listen_port"] != box.port {
		t.Fatal(in)
	}
	// Verify sing-box 1.14+ DNS and route fields.
	dnsServers := box.config["dns"].(object)["servers"].([]object)
	if len(dnsServers) != 1 || dnsServers[0]["tag"] != "local" || dnsServers[0]["type"] != "local" {
		t.Fatalf("unexpected dns config: %v", dnsServers)
	}
	routeCfg := box.config["route"].(object)
	if routeCfg["default_domain_resolver"] != "local" {
		t.Fatalf("missing default_domain_resolver: %v", routeCfg)
	}
	users := in[0]["users"].([]object)
	rules := routeCfg["rules"].([]object)
	outs := box.config["outbounds"].([]object)
	want := []string{"shadowsocks", "vless", "hysteria2", "trojan", "anytls", "vmess", "tuic"}
	if len(outs) != len(want) || len(users) != len(want) || len(rules) != len(want) {
		t.Fatal(box.config)
	}
	secrets := map[string]bool{}
	for i, out := range outs {
		ref := out["tag"].(string)
		u, err := url.Parse(p.routes[ref])
		must(t, err)
		pw, _ := u.User.Password()
		if out["type"] != want[i] || u.User.Username() != ref || pw == "" || secrets[pw] || users[i]["username"] != ref || users[i]["password"] != pw || rules[i]["auth_user"].([]string)[0] != ref || rules[i]["action"] != "route" || rules[i]["outbound"] != ref {
			t.Fatal(ref, rules[i])
		}
		secrets[pw] = true
	}
	if outs[0]["tag"] != "ss2022" || outs[0]["method"] != "2022-blake3-aes-128-gcm" {
		t.Fatalf("expected ss2022 in sing-box companion: %v", outs[0])
	}
	if outs[1]["tls"].(object)["reality"].(object)["short_id"] != "ab09" || outs[2]["obfs"].(object)["type"] != "salamander" || outs[3]["transport"].(object)["service_name"] != "service" || outs[5]["security"] != "aes-128-gcm" {
		t.Fatal(outs)
	}
	for _, child := range p.children[1:] {
		cfg := child.config
		ref := cfg["activeProfile"].(string)
		u, err := url.Parse(p.routes[ref])
		must(t, err)
		pw, _ := u.User.Password()
		auth := cfg["socks5Authentication"].([]object)[0]
		if child.name != "mieru-"+ref || cfg["rpcPort"] != 0 || cfg["socks5ListenLAN"] != false || cfg["socks5Port"] != child.port || auth["user"] != ref || auth["password"] != pw {
			t.Fatal(cfg)
		}
		profile := cfg["profiles"].([]object)[0]
		server := profile["servers"].([]object)[0]
		bindings := server["portBindings"].([]object)
		if ref == "client" {
			tp, _ := profile["trafficPattern"].(map[string]any)
			le, _ := tp["lowEntropy"].(map[string]any)
			if profile["profileName"] != ref || profile["user"].(object)["name"] != "user" || profile["mtu"] != 1350 || profile["multiplexing"].(object)["level"] != "MULTIPLEXING_LOW" || le["mode"] != "LOW_ENTROPY_MODE_40" || server["ipAddress"] != "192.0.2.9" || bindings[0]["portRange"] != "9100-9102" || bindings[0]["protocol"] != "UDP" {
				t.Fatal(profile)
			}
		} else if server["domainName"] != "example.org" || bindings[0]["port"] != 7001 || profile["trafficPattern"] != nil {
			t.Fatal(server)
		}
	}

	// Invalid mieru outbound traffic_pattern must fail closed during prepare.
	bad := companionTopology()
	ob := bad.Outbounds["client"]
	ob.TrafficPattern = "not-valid-base64!!!"
	bad.Outbounds["client"] = ob
	var badPlan routingPlan
	if err := badPlan.prepare(bad); err == nil {
		t.Fatal("expected prepare to reject invalid mieru outbound traffic_pattern")
	}
}

func TestNativeSSDoesNotNeedSingboxCompanion(t *testing.T) {
	v := sshTopology(1, 443)
	v.Outbounds = map[string]panelapi.OutboundSpec{
		"s1": {Type: "shadowsocks", ID: 1, Server: "192.0.2.1", ServerPort: 8388, Method: "aes-128-gcm", Password: "pw"},
		"s2": {Type: "ss", ID: 2, Server: "192.0.2.2", ServerPort: 8388, Method: "chacha20-ietf-poly1305", Password: "pw"},
		"s3": {Type: "ss", ID: 3, Server: "192.0.2.3", ServerPort: 8388, Method: "aes-256-gcm", Password: "pw"},
	}
	v.Nodes[0].OutboundRef = "s1"
	v.Nodes[0].ExtraOutbounds = []string{"s2", "s3"}
	if needsSingboxCompanion(v) {
		t.Fatal("classic SS AEAD outbounds must not require sing-box companion")
	}
	var p routingPlan
	must(t, p.prepare(v))
	if len(p.children) != 0 {
		t.Fatalf("expected 0 companion children, got %d", len(p.children))
	}

	// Adding a plugin or SS-2022 switches back to requiring sing-box.
	v.Outbounds["s2"] = panelapi.OutboundSpec{Type: "ss", ID: 2, Server: "192.0.2.2", ServerPort: 8388, Method: "2022-blake3-aes-128-gcm", Password: "pw"}
	if !needsSingboxCompanion(v) {
		t.Fatal("SS-2022 outbound must require sing-box companion")
	}
}

func TestSingboxCompanionConfigCheckRealBinary(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("MINI_AGENT_SINGBOX_OUT_BIN"))
	if bin == "" {
		t.Skip("set MINI_AGENT_SINGBOX_OUT_BIN to validate generated companion config with real sing-box")
	}
	v := companionTopology()
	var p routingPlan
	must(t, p.prepare(v))
	data, err := json.Marshal(p.children[0].config)
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	must(t, checkSingbox(ctx, bin, t.TempDir(), data))
}

func buildTestSingboxTarGz(t *testing.T, binContent []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	binName := "sing-box-1.14.11-test/sing-box"
	if runtime.GOOS == "windows" {
		binName = "sing-box-1.14.11-test/sing-box.exe"
	}
	must(t, tw.WriteHeader(&tar.Header{
		Name:     binName,
		Mode:     0o755,
		Size:     int64(len(binContent)),
		Typeflag: tar.TypeReg,
	}))
	_, err := tw.Write(binContent)
	must(t, err)
	lic := []byte("GPL-3.0")
	must(t, tw.WriteHeader(&tar.Header{
		Name:     "sing-box-1.14.11-test/LICENSE",
		Mode:     0o644,
		Size:     int64(len(lic)),
		Typeflag: tar.TypeReg,
	}))
	_, err = tw.Write(lic)
	must(t, err)
	must(t, tw.Close())
	must(t, gz.Close())
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func serveDownloadFixture(t *testing.T, archive []byte, delay time.Duration) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	var hits atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	addr := ln.Addr().String()

	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				rd := bufio.NewReader(conn)
				line, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				for {
					h, err := rd.ReadString('\n')
					if err != nil || h == "\r\n" {
						break
					}
				}
				fields := strings.Fields(line)
				if len(fields) < 2 {
					return
				}
				if strings.HasPrefix(fields[1], "/v") {
					hits.Add(1)
					fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: http://%s/cdn/sing-box.tar.gz\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", addr)
					return
				}
				if delay > 0 {
					time.Sleep(delay)
				}
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(archive))
				_, _ = conn.Write(archive)
			}(c)
		}
	}()
	return "http://" + addr, &hits
}

func stubSingboxDownloadEnv(t *testing.T, baseURL, filename, sha string) {
	t.Helper()
	t.Setenv("MINI_AGENT_SINGBOX_OUT_BIN", "")
	t.Setenv("MINI_AGENT_SINGBOX_DOWNLOAD_URL", "")
	t.Setenv("MINI_AGENT_DISABLE_AUTO_DOWNLOAD", "")

	origLook := singboxLookPathFn
	origPlat := singboxPlatformKey
	origAssets := singboxAssetMap
	origBase := singboxDownloadBase
	t.Cleanup(func() {
		singboxLookPathFn = origLook
		singboxPlatformKey = origPlat
		singboxAssetMap = origAssets
		singboxDownloadBase = origBase
	})
	singboxLookPathFn = func(string) (string, error) { return "", exec.ErrNotFound }
	singboxPlatformKey = func() string { return "test/arch" }
	singboxAssetMap = map[string]singboxAsset{"test/arch": {filename: filename, sha256: sha}}
	singboxDownloadBase = baseURL
}

func TestEnsureSingboxBinaryStreamVerifyAndCleanup(t *testing.T) {
	payload := []byte("fake-sing-box-binary-payload-v1.14.11")
	archive, sum := buildTestSingboxTarGz(t, payload)
	baseURL, hits := serveDownloadFixture(t, archive, 0)
	stubSingboxDownloadEnv(t, baseURL, "sing-box-test.tar.gz", sum)

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	must(t, os.MkdirAll(binDir, 0o700))
	oldBin := filepath.Join(binDir, "sing-box-1.12.0")
	must(t, os.WriteFile(oldBin, []byte("old"), 0o700))

	gotPath, err := ensureSingboxBinary(context.Background(), dir)
	must(t, err)
	if gotPath != managedSingboxPath(dir) {
		t.Fatalf("unexpected path %q", gotPath)
	}
	data, err := os.ReadFile(gotPath)
	must(t, err)
	if !bytes.Equal(data, payload) {
		t.Fatalf("extracted binary mismatch")
	}
	if _, err := os.Stat(oldBin); !os.IsNotExist(err) {
		t.Fatalf("expected old managed binary %q to be cleaned up", oldBin)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 download, got %d", hits.Load())
	}

	// Second call hits the versioned cache with zero network requests.
	gotPath2, err := ensureSingboxBinary(context.Background(), dir)
	must(t, err)
	if gotPath2 != gotPath || hits.Load() != 1 {
		t.Fatalf("expected cached hit, got hits=%d", hits.Load())
	}

	// Bad SHA-256 must fail cleanly and leave no temp/target file behind.
	badDir := t.TempDir()
	singboxAssetMap = map[string]singboxAsset{"test/arch": {filename: "sing-box-test.tar.gz", sha256: strings.Repeat("0", 64)}}
	if _, err := ensureSingboxBinary(context.Background(), badDir); !errors.Is(err, errCompanionDownloadFailed) {
		t.Fatalf("expected errCompanionDownloadFailed, got %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(badDir, "bin"))
	if len(entries) != 0 {
		t.Fatalf("expected no leftover files after sha256 mismatch, found %d", len(entries))
	}
}

func TestAsyncSingboxPrefetchNoDowntime(t *testing.T) {
	payload := []byte("fake-sing-box-for-async-prefetch")
	archive, sum := buildTestSingboxTarGz(t, payload)
	baseURL, hits := serveDownloadFixture(t, archive, 120*time.Millisecond)
	stubSingboxDownloadEnv(t, baseURL, "sing-box-test.tar.gz", sum)

	c := testOptions(t, "ssh")
	ln1, port1 := localPort(t)
	ln1.Close()
	v1 := sshTopology(1, port1)
	s := panelapi.NewTopologySlotStore(c.dir)
	must(t, s.WriteCandidate(v1))
	must(t, s.PromoteCandidate())

	v2 := sshTopology(2, port1)
	v2.Outbounds = map[string]panelapi.OutboundSpec{
		"vl": {Type: "vless", ID: 99, Server: "192.0.2.3", ServerPort: 443, UUID: "ff96a71d-b182-4b55-892f-d3b47c66dc54"},
	}
	v2.Nodes[0].OutboundRef = "vl"
	v2JSON, err := json.Marshal(v2)
	must(t, err)

	c.url = panelFixture(t, func(_ string, _ map[string]string, _ []byte) (int, string, string) {
		return 200, okHeaders, string(v2JSON)
	})
	c.every = 5 * time.Second // long interval proves prefetchReady wakes runV2 immediately

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := runV2(ctx, c)
	must(t, err)
	if code != 75 {
		t.Fatalf("expected exit 75 after async prefetch completed, got %d", code)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 background download, got %d", hits.Load())
	}
	if _, err := os.Stat(managedSingboxPath(c.dir)); err != nil {
		t.Fatalf("expected downloaded binary at %s: %v", managedSingboxPath(c.dir), err)
	}
	f, err := s.Failure()
	must(t, err)
	if f != nil {
		t.Fatalf("async prefetch must not record failure lock: %+v", f)
	}
	cand, err := s.Candidate()
	must(t, err)
	if cand.TopologyRev != 2 {
		t.Fatalf("expected candidate rev 2, got %d", cand.TopologyRev)
	}
}

func TestHelperSleepProcess(t *testing.T) {
	if os.Getenv("MINI_AGENT_HELPER_SLEEP") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
}

func TestCompanionCrashTriggersSelfHealExit75(t *testing.T) {
	c := testOptions(t, "ssh")
	ln, port := localPort(t)
	ln.Close()
	v := sshTopology(1, port)
	s := panelapi.NewTopologySlotStore(c.dir)
	must(t, s.WriteCandidate(v))
	must(t, s.PromoteCandidate())

	vJSON, err := json.Marshal(v)
	must(t, err)
	c.url = panelFixture(t, func(_ string, _ map[string]string, _ []byte) (int, string, string) {
		return 200, okHeaders, string(vJSON)
	})

	r, err := newV2(context.Background(), c)
	must(t, err)
	must(t, r.boot(context.Background()))
	defer r.closeData()

	// Attach a real helper subprocess as a companion and kill it to simulate OOM.
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperSleepProcess")
	cmd.Env = append(os.Environ(), "MINI_AGENT_HELPER_SLEEP=1")
	must(t, cmd.Start())
	ch := &companion{name: "singbox", cmd: cmd, exited: make(chan struct{})}
	go func() {
		ch.exitErr = cmd.Wait()
		close(ch.exited)
	}()
	r.companions = []*companion{ch}
	r.startCompanionMonitor()

	must(t, cmd.Process.Kill())
	select {
	case died := <-r.companionDied:
		if died != "singbox" {
			t.Fatalf("unexpected companion name %q", died)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for companion crash notification")
	}
}

func TestCompanionProcesses(t *testing.T) {
	for _, name := range []string{"MINI_AGENT_SINGBOX_OUT_BIN", "MINI_AGENT_MIERU_BIN"} {
		if os.Getenv(name) == "" {
			t.Skip("set companion binary paths for the live check")
		}
	}
	c := testOptions(t, "ssh")
	v := companionTopology()
	ln, port := localPort(t)
	ln.Close()
	v.Nodes[0].ServerPort = port
	r, err := newV2(t.Context(), c)
	must(t, err)
	defer r.closeData()
	must(t, r.slots.WriteCandidate(v))
	must(t, r.boot(t.Context()))
	children := r.companions
	if len(children) != 2 {
		t.Fatal(len(children))
	}
	for _, child := range children {
		path := filepath.Join(c.dir, "outbound-companion."+child.name+".json")
		data, err := os.ReadFile(path)
		must(t, err)
		if !json.Valid(data) || !child.alive() {
			t.Fatal(child.name)
		}
		if child.name == "singbox" {
			if !slices.Equal(child.cmd.Args[1:], []string{"run", "-c", path}) || os.Getenv("GOMEMLIMIT") == "" && !slices.Contains(child.cmd.Env, "GOMEMLIMIT=192MiB") {
				t.Fatal(child.cmd.Args)
			}
		} else if !slices.Contains(child.cmd.Env, "MIERU_CONFIG_JSON_FILE="+path) {
			t.Fatal("wrong Mieru path")
		}
	}
	front := r.engine
	tag := v.Nodes[0].InboundTag()
	for _, active := range []bool{true, false} {
		v.Nodes[0].ChainLinks = nil
		v.UsersRev = "revoked"
		if active {
			v.UsersRev = "selected"
			v.Nodes[0].ChainLinks = []panelapi.ChainLink{{UserID: 1, OutboundRef: "ss"}}
		}
		must(t, r.applyHot(t.Context(), v))
		saved, err := r.slots.LastGood()
		must(t, err)
		_, ref, _, _, ok := r.users.ResolveRoute(tag, panelapi.ChainUUID("sample", 21))
		if ok != active || ok && ref != "ss" || r.engine != front || saved.TopologyRev != 3 || !slices.Equal(saved.Nodes[0].ChainLinks, v.Nodes[0].ChainLinks) {
			t.Fatal("chain hot update failed", active)
		}
		for i, child := range children {
			if child != r.companions[i] || !child.alive() {
				t.Fatal("companion restarted")
			}
		}
	}
	r.closeData()
	for _, child := range children {
		if child.cmd.ProcessState == nil || child.alive() {
			t.Fatal("unreaped companion")
		}
	}
}

func TestEarlyCompanionExit(t *testing.T) {
	child := &companion{cmd: exec.Command(os.Args[0], "-test.run=^$")}
	must(t, child.cmd.Run())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := probeListeners(ctx, testOptions(t, "ssh"), sshTopology(1, 443), child)
	if err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatal(err)
	}
}
