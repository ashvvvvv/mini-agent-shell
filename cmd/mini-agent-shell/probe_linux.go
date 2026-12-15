//go:build linux

package main

import (
	"bufio"
	"context"
	"mini-agent-shell/core"
	"os"
	"strconv"
	"strings"
)

func processAlive(p *os.Process) bool {
	pid, _ := core.ProcessIdentity(p.Pid)
	return pid != 0
}

// Verify ownership as well as port numbers. A different service occupying a
// candidate port must never make a failed subprocess look healthy.
func listenersReady(ctx context.Context, c v2Options, want map[listenerKey]string) bool {
	binary := c.opts.BinaryPath
	if binary == "" {
		binary = c.driver.Name()
		if binary == "singbox" {
			binary = "sing-box"
		}
	}
	pid := c.managedPID
	if pid > 0 {
		pid, _ = core.ProcessIdentity(pid)
	} else {
		pid, _ = core.ExternalProcessIdentity(0, binary)
	}
	if pid == 0 {
		return false
	}
	dir := "/proc/" + strconv.Itoa(pid) + "/fd/"
	fds, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	owned := map[string]bool{}
	for _, fd := range fds {
		link, _ := os.Readlink(dir + fd.Name())
		if strings.HasPrefix(link, "socket:[") {
			owned[strings.TrimSuffix(link[8:], "]")] = true
		}
	}
	found := map[listenerKey]bool{}
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if ctx.Err() != nil {
			return false
		}
		f, err := os.Open("/proc/net/" + table)
		if err != nil {
			continue
		}
		rd := bufio.NewScanner(f)
		for ctx.Err() == nil && rd.Scan() {
			fields := strings.Fields(rd.Text())
			if len(fields) < 10 || !owned[fields[9]] {
				continue
			}
			network := strings.TrimSuffix(table, "6")
			if network == "tcp" && fields[3] != "0A" {
				continue
			}
			_, hex, _ := strings.Cut(fields[1], ":")
			port, _ := strconv.ParseInt(hex, 16, 32)
			k := listenerKey{network, int(port)}
			if _, ok := want[k]; ok {
				found[k] = true
			}
		}
		f.Close()
	}
	return len(found) == len(want)
}
