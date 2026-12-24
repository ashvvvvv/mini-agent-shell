//go:build !linux

package egress

import (
	"net"
	"syscall"
)

func tuneLoopbackRawConn(_ syscall.RawConn) error { return nil }

func tuneLoopbackConn(conn net.Conn) {
	if !isLoopbackConn(conn) {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(loopbackTCPBufBytes)
		_ = tc.SetReadBuffer(loopbackTCPBufBytes)
	}
}
