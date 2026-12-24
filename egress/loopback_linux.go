//go:build linux

package egress

import (
	"errors"
	"net"
	"syscall"
)

// TCP_NOTSENT_LOWAT from Linux UAPI <linux/tcp.h>.
const linuxTCPNotsentLowat = 25

func tuneLoopbackRawConn(c syscall.RawConn) error {
	if c == nil {
		return nil
	}
	var setErr error
	if err := c.Control(func(fd uintptr) {
		e1 := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, loopbackTCPBufBytes)
		e2 := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, loopbackTCPBufBytes)
		e3 := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat, loopbackTCPNotsentLowat)
		setErr = errors.Join(e1, e2, e3)
	}); err != nil {
		return err
	}
	return setErr
}

func tuneLoopbackConn(conn net.Conn) {
	if !isLoopbackConn(conn) {
		return
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	if raw, err := tc.SyscallConn(); err == nil {
		_ = tuneLoopbackRawConn(raw)
	}
}
