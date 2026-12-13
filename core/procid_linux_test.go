//go:build linux

package core

import (
	"os"
	"testing"
)

func TestLinuxProcessIdentity(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pid, ticks := ProcessIdentity(os.Getpid())
	if pid != os.Getpid() || ticks == 0 {
		t.Fatal(pid, ticks)
	}
	if id, start := ExternalProcessIdentity(pid, exe); id != pid || start != ticks {
		t.Fatal(id, start)
	}
	if id, start := ProcessIdentity(-1); id != 0 || start != 0 {
		t.Fatal("unknown process returned a baseline identity")
	}
}
