//go:build linux

package core

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProcessIdentity reads starttime (field 22). The comm field may contain spaces or ')'.
func ProcessIdentity(pid int) (int, uint64) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0
	}
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, 0
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) <= 19 || fields[0] == "Z" {
		return 0, 0
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0
	}
	return pid, ticks
}

// Refuse ambiguous attach targets. A shell wrapper is not the counter source.
func ExternalProcessIdentity(pid int, binary string) (int, uint64) {
	name := filepath.Base(binary)
	matches := func(id string) bool {
		exe, err := os.Readlink("/proc/" + id + "/exe")
		return err == nil && filepath.Base(strings.TrimSuffix(exe, " (deleted)")) == name
	}
	if pid > 0 && matches(strconv.Itoa(pid)) {
		return ProcessIdentity(pid)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, 0
	}
	found := 0
	for _, e := range entries {
		id, err := strconv.Atoi(e.Name())
		if err != nil || !matches(e.Name()) {
			continue
		}
		if found != 0 {
			return 0, 0
		}
		found = id
	}
	if found == 0 {
		return 0, 0
	}
	return ProcessIdentity(found)
}
