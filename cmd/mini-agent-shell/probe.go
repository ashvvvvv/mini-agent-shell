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

func nodeWantedListeners(nodes []panelapi.SyncNode) map[listenerKey]string {
	want := map[listenerKey]string{}
	for _, n := range nodes {
		host := n.Listen
		if host == "" || net.ParseIP(host).IsUnspecified() {
			host = "127.0.0.1"
		}
		switch {
		case n.Mieru != nil && len(n.Mieru.PortBindings) > 0:
			for _, b := range n.Mieru.PortBindings {
				proto := strings.ToLower(strings.TrimSpace(b.Protocol))
				if proto == "" {
					proto = "tcp"
				}
				first, last := b.Port, b.Port
				if rng := strings.TrimSpace(b.PortRange); rng != "" {
					if a, z, ok := strings.Cut(rng, "-"); ok {
						first, _ = strconv.Atoi(strings.TrimSpace(a))
						last, _ = strconv.Atoi(strings.TrimSpace(z))
					} else {
						first, _ = strconv.Atoi(rng)
						last = first
					}
				}
				if first > 0 && last >= first {
					for p := first; p <= last; p++ {
						want[listenerKey{proto, p}] = host
					}
				}
			}
		case strings.HasPrefix(n.Key(), "hysteria:"):
			want[listenerKey{"udp", n.ServerPort}] = host
		default:
			want[listenerKey{"tcp", n.ServerPort}] = host
		}
	}
	return want
}

func probeListeners(ctx context.Context, c v2Options, v panelapi.SyncResponse, children ...*companion) error {
	return probeEngineSlots(ctx, c, []engineSlot{{
		driver:     c.driver,
		nodes:      v.Nodes,
		binaryPath: c.opts.BinaryPath,
		managedPID: c.managedPID,
	}}, children...)
}

func probeEngineSlots(ctx context.Context, c v2Options, slots []engineSlot, children ...*companion) error {
	slotWants := make([]map[listenerKey]string, len(slots))
	for i, s := range slots {
		slotWants[i] = nodeWantedListeners(s.nodes)
	}
	for {
		ready := true
		for i, s := range slots {
			if s.driver.Name() == "ssh" || len(s.nodes) == 0 {
				continue
			}
			if len(slotWants[i]) == 0 {
				return fmt.Errorf("listener readiness: no valid ports resolved for %s", s.driver.Name())
			}
			sc := c
			sc.driver = s.driver
			sc.managedPID = s.managedPID
			sc.opts.BinaryPath = s.binaryPath
			if !listenersReady(ctx, sc, slotWants[i]) {
				ready = false
				break
			}
		}
		for _, child := range children {
			p := child.cmd.Process
			if !processAlive(p) {
				return fmt.Errorf("%s companion exited during startup", child.name)
			}
			owner := c
			owner.managedPID = p.Pid
			if ready && listenersReady(ctx, owner, map[listenerKey]string{{"tcp", child.port}: "127.0.0.1"}) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(child.port)))
				if err == nil {
					conn.Close()
					continue
				}
			}
			ready = false
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("listener readiness: %w", ctx.Err())
		case <-time.After(75 * time.Millisecond):
		}
	}
}
