package main

import (
	"context"
	"encoding/csv"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func startRuntimeDebugLogger(ctx context.Context, path string, every time.Duration) error {
	if path == "" {
		return nil
	}
	if every <= 0 {
		every = time.Second
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write([]string{
		"ts", "goroutines", "heap_alloc_kb", "heap_inuse_kb", "heap_idle_kb", "heap_released_kb",
		"stack_inuse_kb", "sys_kb", "num_gc", "vm_rss_kb", "cgroup_mem_kb",
	}); err != nil {
		_ = f.Close()
		return err
	}
	w.Flush()

	go func() {
		defer f.Close()
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		sample := func() {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			_ = w.Write([]string{
				time.Now().Format(time.RFC3339),
				strconv.Itoa(runtime.NumGoroutine()),
				strconv.FormatUint(ms.HeapAlloc>>10, 10),
				strconv.FormatUint(ms.HeapInuse>>10, 10),
				strconv.FormatUint(ms.HeapIdle>>10, 10),
				strconv.FormatUint(ms.HeapReleased>>10, 10),
				strconv.FormatUint(ms.StackInuse>>10, 10),
				strconv.FormatUint(ms.Sys>>10, 10),
				strconv.FormatUint(uint64(ms.NumGC), 10),
				strconv.FormatInt(readProcVmRSSKB(), 10),
				strconv.FormatInt(readCgroupMemoryKB(), 10),
			})
			w.Flush()
		}
		sample()
		for {
			select {
			case <-ctx.Done():
				sample()
				return
			case <-ticker.C:
				sample()
			}
		}
	}()
	log.Printf("runtime diagnostics logging to %s every %s", path, every)
	return nil
}

func readProcVmRSSKB() int64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return -1
}

func readCgroupMemoryKB() int64 {
	for _, p := range []string{"/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory/memory.usage_in_bytes"} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		if err == nil {
			return v >> 10
		}
	}
	return -1
}

var _ = fmt.Sprintf
