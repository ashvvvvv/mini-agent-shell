package main

import (
	"os"
	"syscall"
)

func processAlive(p *os.Process) bool {
	var alive bool
	p.WithHandle(func(h uintptr) {
		state, _ := syscall.WaitForSingleObject(syscall.Handle(h), 0)
		alive = state == syscall.WAIT_TIMEOUT
	})
	return alive
}
