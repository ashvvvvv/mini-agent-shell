package singbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const defaultCommandTimeout = 15 * time.Second

// Runner abstracts external CLI validation (`sing-box check -c ...`) and
// instance-scoped reload triggering so the adapter can be tested thoroughly
// without requiring a live sing-box daemon.
type Runner interface {
	CheckConfig(ctx context.Context, bin, configPath string) error
	ReloadExternal(ctx context.Context, bin, configPath string) error
}

type execRunner struct{}

func (execRunner) CheckConfig(ctx context.Context, bin, configPath string) error {
	_, _, err := runCommand(ctx, bin, "check", "-c", configPath)
	return err
}

// ReloadExternal triggers a strictly instance-scoped reload of sing-box (M-02).
// It NEVER broadcasts `pkill -HUP -x sing-box` across unrelated instances.
// Priority order:
//  1. SINGBOX_RELOAD_CMD env var
//  2. SINGBOX_PID_FILE env var (signals exact PID)
//  3. systemd unit SINGBOX_SERVICE (default "sing-box") via `systemctl reload`
//  4. Linux `/proc/<pid>/cmdline` exact configPath match (only if exactly 1 PID matches)
func (execRunner) ReloadExternal(ctx context.Context, bin, configPath string) error {
	if custom := strings.TrimSpace(os.Getenv("SINGBOX_RELOAD_CMD")); custom != "" {
		if runtime.GOOS == "windows" {
			_, _, err := runCommand(ctx, "cmd", "/C", custom)
			return err
		}
		_, _, err := runCommand(ctx, "sh", "-c", custom)
		return err
	}
	if runtime.GOOS == "windows" {
		return fmt.Errorf("automatic external sing-box reload is not supported on windows; set SINGBOX_RELOAD_CMD or use -exec-start")
	}

	if pidFile := strings.TrimSpace(os.Getenv("SINGBOX_PID_FILE")); pidFile != "" {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return fmt.Errorf("read SINGBOX_PID_FILE %q: %w", pidFile, err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 1 {
			return fmt.Errorf("invalid PID %q in SINGBOX_PID_FILE %q", strings.TrimSpace(string(raw)), pidFile)
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			return fmt.Errorf("find sing-box pid %d: %w", pid, err)
		}
		if err := proc.Signal(syscall.SIGHUP); err != nil {
			return fmt.Errorf("signal SIGHUP to sing-box pid %d: %w", pid, err)
		}
		return nil
	}

	svc := strings.TrimSpace(os.Getenv("SINGBOX_SERVICE"))
	if svc == "" {
		svc = "sing-box"
	}
	if _, _, err := runCommand(ctx, "systemctl", "is-active", "--quiet", svc); err == nil {
		if _, _, err := runCommand(ctx, "systemctl", "reload", svc); err != nil {
			return fmt.Errorf("systemctl reload %s: %w", svc, err)
		}
		return nil
	}

	if runtime.GOOS == "linux" && configPath != "" {
		pids := findLinuxSingboxPIDsByConfig(bin, configPath)
		if len(pids) == 1 {
			proc, err := os.FindProcess(pids[0])
			if err != nil {
				return fmt.Errorf("find sing-box pid %d: %w", pids[0], err)
			}
			if err := proc.Signal(syscall.SIGHUP); err != nil {
				return fmt.Errorf("signal SIGHUP to sing-box pid %d: %w", pids[0], err)
			}
			return nil
		}
		if len(pids) > 1 {
			return fmt.Errorf("ambiguous sing-box reload: found %d processes matching config %q (%v); set SINGBOX_SERVICE, SINGBOX_PID_FILE, or SINGBOX_RELOAD_CMD", len(pids), configPath, pids)
		}
	}

	return fmt.Errorf("unable to safely reload sing-box instance for config %q (systemd unit %q inactive and no unique matching PID found); set SINGBOX_SERVICE, SINGBOX_PID_FILE, or SINGBOX_RELOAD_CMD", configPath, svc)
}

func findLinuxSingboxPIDsByConfig(bin, configPath string) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	binBase := filepath.Base(bin)
	if binBase == "" || binBase == "." {
		binBase = "sing-box"
	}
	wantClean := filepath.Clean(configPath)
	wantReal, _ := filepath.EvalSymlinks(wantClean)
	selfPID := os.Getpid()

	var matched []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		parts := bytes.Split(raw, []byte{0})
		if len(parts) < 2 {
			continue
		}
		argv0 := filepath.Base(string(parts[0]))
		if argv0 != binBase && argv0 != "sing-box" {
			continue
		}
		for _, argBytes := range parts[1:] {
			arg := strings.TrimSpace(string(argBytes))
			if arg == "" {
				continue
			}
			argClean := filepath.Clean(arg)
			if argClean == wantClean || (wantReal != "" && argClean == wantReal) {
				matched = append(matched, pid)
				break
			}
		}
	}
	return matched
}

func runCommand(ctx context.Context, bin string, args ...string) ([]byte, []byte, error) {
	runCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, defaultCommandTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.Bytes(), stderr.Bytes(), fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, msg)
		}
		return stdout.Bytes(), stderr.Bytes(), fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}
