package main

import (
	"context"
	"fmt"
	"mini-agent-shell/panelapi"
	"net"
	"strconv"
	"strings"
	"time"
)

type listenerKey struct {
	network string
	port    int
}

func probeListeners(ctx context.Context, c v2Options, v panelapi.SyncResponse) error {
	want := map[listenerKey]string{}
	for _, relay := range c.opts.LocalRelays {
		want[listenerKey{"tcp", relay.Port}] = "127.0.0.1"
	}
	for _, n := range v.Nodes {
		host := n.Listen
		if host == "" || net.ParseIP(host).IsUnspecified() {
			host = "127.0.0.1"
		}
		switch {
		case n.Mieru != nil && len(n.Mieru.PortBindings) > 0:
			for _, b := range n.Mieru.PortBindings {
				first, last := b.Port, b.Port
				if b.PortRange != "" {
					a, z, _ := strings.Cut(b.PortRange, "-")
					first, _ = strconv.Atoi(a)
					last, _ = strconv.Atoi(z)
				}
				for p := first; p <= last; p++ {
					want[listenerKey{strings.ToLower(b.Protocol), p}] = host
				}
			}
		case strings.HasPrefix(n.Key(), "hysteria:"):
			want[listenerKey{"udp", n.ServerPort}] = host
		default:
			want[listenerKey{"tcp", n.ServerPort}] = host
		}
	}
	for {
		if listenersReady(ctx, c, want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("listener readiness: %w", ctx.Err())
		case <-time.After(75 * time.Millisecond):
		}
	}
}
