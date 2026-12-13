//go:build !linux

package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"
)

func listenersReady(ctx context.Context, _ v2Options, want map[listenerKey]string) bool {
	for k, host := range want {
		if ctx.Err() != nil {
			return false
		}
		if k.network == "udp" {
			// Where port ownership is unavailable, require a busy socket in addition
			// to the adapter API probe. A free UDP port means startup is incomplete.
			var listen net.ListenConfig
			conn, err := listen.ListenPacket(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(k.port)))
			if err == nil {
				conn.Close()
				return false
			}
			if !errors.Is(err, syscall.EADDRINUSE) {
				return false
			}
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return false
		}
		d := net.Dialer{Timeout: 100 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(k.port)))
		if err != nil {
			return false
		}
		conn.Close()
	}
	return true
}
