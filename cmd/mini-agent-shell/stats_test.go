package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"mini-agent-shell/core"
)

func TestStatsAPIRejectsResetOverTCPAndPreservesCounters(t *testing.T) {
	// Pick a free loopback TCP port.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	hook := core.NewTrafficHook(core.NewUserManager(0))
	st := hook.Storage("vless-in", "301")
	st.UpCounter.Add(1234)
	st.DownCounter.Add(5678)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveStats(ctx, addr, hook, nil)
	}()

	// Wait briefly for listener startup.
	var conn net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.Dial("tcp", addr)
		if err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial stats api %s: %v", addr, err)
	}
	_ = conn.Close()

	httpGet := func(target string) (string, string) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", target, err)
		}
		defer c.Close()
		_, _ = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, addr)
		br := bufio.NewReader(c)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(line) == "" {
				break
			}
		}
		body, _ := io.ReadAll(br)
		return strings.TrimSpace(statusLine), string(body)
	}

	// R-03: Attempting /stats?reset=1 over TCP MUST be rejected with 403 Forbidden!
	status, _ := httpGet("/stats?reset=1")
	if !strings.Contains(status, "403") {
		t.Fatalf("R-03: expected 403 Forbidden for /stats?reset=1, got %q", status)
	}

	// Counters MUST remain 100% intact!
	if got := hook.SnapshotDelta()["vless-in"]["301"]; got != [2]int64{1234, 5678} {
		t.Fatalf("R-03: counters modified after rejected reset: got %v, want [1234 5678]", got)
	}

	// Normal read-only /stats and /stats?delta=1 MUST still succeed.
	okStatus, body := httpGet("/stats?delta=1")
	if !strings.Contains(okStatus, "200") || !strings.Contains(body, `"301":[1234,5678]`) {
		t.Fatalf("unexpected /stats?delta=1 response: status=%q body=%q", okStatus, body)
	}

	cancel()
	<-done
}
