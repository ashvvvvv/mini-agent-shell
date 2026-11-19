package mieru

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"mini-xray-agent/core"
	"mini-xray-agent/panelapi"

	"github.com/enfein/mieru/v3/apis/client"
	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func allocateFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTCPEchoServer(t *testing.T) (*net.TCPAddr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start tcp echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr), func() { _ = ln.Close() }
}

func startUDPEchoServer(t *testing.T) (*net.UDPAddr, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("start udp echo: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr), func() { _ = pc.Close() }
}

func newTestMieruClient(t *testing.T, port int, username, password string) client.Client {
	t.Helper()
	mc := client.NewClient()
	cfg := &client.ClientConfig{
		Profile: &appctlpb.ClientProfile{
			ProfileName: proto.String("test"),
			User: &appctlpb.User{
				Name:     proto.String(username),
				Password: proto.String(password),
			},
			Servers: []*appctlpb.ServerEndpoint{
				{
					IpAddress: proto.String("127.0.0.1"),
					PortBindings: []*appctlpb.PortBinding{
						{
							Port:     proto.Int32(int32(port)),
							Protocol: appctlpb.TransportProtocol_TCP.Enum(),
						},
					},
				},
			},
			Mtu: proto.Int32(1400),
		},
	}
	if err := mc.Store(cfg); err != nil {
		t.Fatalf("mieru client Store: %v", err)
	}
	if err := mc.Start(); err != nil {
		t.Fatalf("mieru client Start: %v", err)
	}
	return mc
}

func TestMieruEndToEndTCPAndUDPTrafficAccountingAndHotReload(t *testing.T) {
	tcpEchoAddr, stopTCPEcho := startTCPEchoServer(t)
	defer stopTCPEcho()
	udpEchoAddr, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()

	mieruPort := allocateFreePort(t)
	nodeCfg := panelapi.NodeConfig{
		Protocol:   "mieru",
		ListenIP:   "127.0.0.1",
		ServerPort: mieruPort,
		Transport:  "TCP+UDP",
		MTU:        1400,
	}

	ir, err := core.BuildSingleNodeIR(nodeCfg, core.XboardGenerateOptions{
		Out: filepath.Join(t.TempDir(), "config.json"),
	})
	if err != nil {
		t.Fatalf("BuildSingleNodeIR: %v", err)
	}

	rawJSON, err := NewDriver().MarshalConfig(ir)
	if err != nil {
		t.Fatalf("MarshalConfig: %v", err)
	}

	userMgr := core.NewUserManager(100)
	hook := core.NewTrafficHook(userMgr)
	engine, err := NewEngineFromBytes(rawJSON, hook)
	if err != nil {
		t.Fatalf("NewEngineFromBytes: %v", err)
	}
	// Start before panel users arrive (verifies bootstrap placeholder works).
	if err := engine.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer engine.Close()

	// Apply panel user (Xboard style: username == password == UUID).
	userUUID := "b831381d-6324-4d53-ad4f-8cda48b30811"
	u1 := panelapi.User{ID: 301, UUID: userUUID, SpeedLimit: 50}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1}); err != nil {
		t.Fatalf("ApplyEngine initial: %v", err)
	}

	mc := newTestMieruClient(t, mieruPort, userUUID, userUUID)
	defer mc.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. TCP Echo through Mieru + verify traffic accounting mapped to numeric ID "301".
	tcpConn, err := mc.DialContext(ctx, tcpEchoAddr)
	if err != nil {
		t.Fatalf("mieru TCP DialContext: %v", err)
	}
	tcpMsg := []byte("hello-mieru-tcp-shell-test")
	if _, err := tcpConn.Write(tcpMsg); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	gotTCP := make([]byte, len(tcpMsg))
	if _, err := io.ReadFull(tcpConn, gotTCP); err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	if string(gotTCP) != string(tcpMsg) {
		t.Fatalf("tcp echo = %q, want %q", gotTCP, tcpMsg)
	}
	_ = tcpConn.Close()

	snap1 := hook.Snapshot(false)
	counts1 := snap1["mieru-in"]["301"]
	if counts1[0] < int64(len(tcpMsg)) || counts1[1] < int64(len(tcpMsg)) {
		t.Fatalf("expected non-zero TCP traffic for user 301, got %v (full=%v)", counts1, snap1)
	}

	// 2. UDP Associate Echo through Mieru + verify traffic counter increases.
	udpStream, err := mc.DialContext(ctx, udpEchoAddr)
	if err != nil {
		t.Fatalf("mieru UDP DialContext: %v", err)
	}
	udpWrap := apicommon.NewUDPAssociateWrapper(apicommon.NewPacketOverStreamTunnel(udpStream))
	udpMsg := []byte("hello-mieru-udp-shell-test")
	if _, err := udpWrap.WriteTo(udpMsg, udpEchoAddr); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	udpBuf := make([]byte, 1024)
	n, _, err := udpWrap.ReadFrom(udpBuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(udpBuf[:n]) != string(udpMsg) {
		t.Fatalf("udp echo = %q, want %q", udpBuf[:n], udpMsg)
	}
	_ = udpStream.Close()

	snap2 := hook.Snapshot(false)
	counts2 := snap2["mieru-in"]["301"]
	if counts2[0] <= counts1[0] || counts2[1] <= counts1[1] {
		t.Fatalf("expected UDP traffic to increase counters: before=%v after=%v", counts1, counts2)
	}

	// 3. Speed-limit-only update must NOT break auth or sessions.
	u1Faster := panelapi.User{ID: 301, UUID: userUUID, SpeedLimit: 200}
	if err := userMgr.ApplyEngine(engine, []panelapi.User{u1Faster}); err != nil {
		t.Fatalf("ApplyEngine speed update: %v", err)
	}
	tcpConn2, err := mc.DialContext(ctx, tcpEchoAddr)
	if err != nil {
		t.Fatalf("mieru TCP after speed limit update: %v", err)
	}
	_ = tcpConn2.Close()

	// 4. Remove user -> new connections with removed credentials must fail.
	if err := userMgr.ApplyEngine(engine, nil); err != nil {
		t.Fatalf("ApplyEngine remove all: %v", err)
	}
	mc2 := newTestMieruClient(t, mieruPort, userUUID, userUUID)
	defer mc2.Stop()
	failCtx, failCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer failCancel()
	if c, err := mc2.DialContext(failCtx, tcpEchoAddr); err == nil {
		_ = c.Close()
		t.Fatal("expected removed user dial to fail, but it succeeded")
	}
}

func TestMieruMitaStandaloneConfigCompat(t *testing.T) {
	raw := []byte(`{
		"listenIPAddress": "127.0.0.1",
		"portBindings": [
			{"port": 20001, "protocol": "TCP"},
			{"portRange": "20010-20012", "protocol": "UDP"}
		],
		"users": [
			{"name": "alice", "password": "secret-password"}
		],
		"mtu": 1400,
		"advancedSettings": {
			"tcpIdleTimeout": "3m",
			"userHintIsMandatory": true
		}
	}`)
	cfg, err := LoadConfigBytes(raw)
	if err != nil {
		t.Fatalf("LoadConfigBytes mita standalone: %v", err)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Tag != "mieru-in" {
		t.Fatalf("unexpected inbounds: %+v", cfg.Inbounds)
	}
	in := cfg.Inbounds[0]
	if len(in.PortBindings) != 2 || len(in.Users) != 1 || in.Users[0].GetName() != "alice" {
		t.Fatalf("unexpected parsed mita inbound: %+v", in)
	}
	if in.TCPIdleTimeout != "3m" || !in.UserHintIsMandatory || in.MTU != 1400 {
		t.Fatalf("unexpected mita advanced settings: %+v", in)
	}
}
