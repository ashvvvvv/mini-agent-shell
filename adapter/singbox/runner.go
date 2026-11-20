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

// ReloadExternal triggers a strictly instance-scoped reload of sing-box (M-01).
// It NEVER broadcasts `pkill -HUP -x sing-box` and NEVER blindly reloads the
// default `sing-box` systemd unit without verifying its live MainPID actually
// serves configPath.
// Priority order:
//  1. SINGBOX_RELOAD_CMD env var
//  2. SINGBOX_PID_FILE env var (signals exact PID)
//  3. Explicit SINGBOX_SERVICE env var (`systemctl reload <svc>`)
//  4. Default systemd unit `sing-box`, ONLY IF on Linux its MainPID `/proc/<pid>/cmdline`
//     matches configPath
//  5. Linux `/proc/<pid>/cmdline` exact configPath match (only if exactly 1 PID matches)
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

	if explicitSvc := strings.TrimSpace(os.Getenv("SINGBOX_SERVICE")); explicitSvc != "" {
		if _, _, err := runCommand(ctx, "systemctl", "reload", explicitSvc); err != nil {
			return fmt.Errorf("systemctl reload %s: %w", explicitSvc, err)
		}
		return nil
	}

	// Only reload default `sing-box` systemd service when we can verify via
	// Linux `/proc/<MainPID>/cmdline` that this unit actually runs configPath (M-01).
	if runtime.GOOS == "linux" && configPath != "" {
		if _, _, err := runCommand(ctx, "systemctl", "is-active", "--quiet", "sing-box"); err == nil {
			if out, _, err := runCommand(ctx, "systemctl", "show", "-p", "MainPID", "--value", "sing-box"); err == nil {
				if mainPID, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && mainPID > 1 {
					if linuxPIDMatchesConfigPath(mainPID, bin, configPath) {
						if _, _, err := runCommand(ctx, "systemctl", "reload", "sing-box"); err != nil {
							return fmt.Errorf("systemctl reload sing-box (MainPID %d): %w", mainPID, err)
						}
						return nil
					}
				}
			}
		}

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

	return fmt.Errorf("unable to safely reload sing-box instance for config %q (no verified matching systemd unit or unique PID found); set SINGBOX_SERVICE, SINGBOX_PID_FILE, or SINGBOX_RELOAD_CMD", configPath)
}

func findLinuxSingboxPIDsByConfig(bin, configPath string) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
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
		if linuxPIDMatchesConfigPath(pid, bin, configPath) {
			matched = append(matched, pid)
		}
	}
	return matched
}

func linuxPIDMatchesConfigPath(pid int, bin, configPath string) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil || len(raw) == 0 {
		return false
	}
	parts := bytes.Split(raw, []byte{0})
	argv := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			argv = append(argv, string(p))
		}
	}
	return cmdlineMatchesConfigPath(argv, bin, configPath)
}

// cmdlineMatchesConfigPath checks whether an argv vector represents a sing-box
// instance configured with the exact target configPath via `-c`/`--config` or
// `-C`/`--config-directory` (matching configPath's parent directory).
func cmdlineMatchesConfigPath(argv []string, bin, configPath string) bool {
	if len(argv) < 2 || strings.TrimSpace(configPath) == "" {
		return false
	}
	binBase := filepath.Base(strings.TrimSpace(bin))
	if binBase == "" || binBase == "." {
		binBase = "sing-box"
	}
	argv0 := filepath.Base(strings.TrimSpace(argv[0]))
	if argv0 != binBase && argv0 != "sing-box" {
		return false
	}

	wantClean := filepath.Clean(configPath)
	wantAbs, _ := filepath.Abs(wantClean)
	wantReal, _ := filepath.EvalSymlinks(wantClean)
	wantDir := filepath.Dir(wantClean)
	wantAbsDir := filepath.Dir(wantAbs)
	wantRealDir := ""
	if wantReal != "" {
		wantRealDir = filepath.Dir(wantReal)
	}

	matchesFile := func(candidate string) bool {
		c := filepath.Clean(strings.TrimSpace(candidate))
		if c == "" || c == "." {
			return false
		}
		if c == wantClean || (wantAbs != "" && c == wantAbs) {
			return true
		}
		if cAbs, err := filepath.Abs(c); err == nil && wantAbs != "" && cAbs == wantAbs {
			return true
		}
		if wantReal != "" {
			if cReal, err := filepath.EvalSymlinks(c); err == nil && cReal == wantReal {
				return true
			}
		}
		return false
	}

	matchesDir := func(candidate string) bool {
		c := filepath.Clean(strings.TrimSpace(candidate))
		if c == "" || c == "." {
			return false
		}
		if c == wantDir || (wantAbsDir != "" && c == wantAbsDir) {
			return true
		}
		if cAbs, err := filepath.Abs(c); err == nil && wantAbsDir != "" && cAbs == wantAbsDir {
			return true
		}
		if wantRealDir != "" {
			if cReal, err := filepath.EvalSymlinks(c); err == nil && cReal == wantRealDir {
				return true
			}
		}
		return false
	}

	for i := 1; i < len(argv); i++ {
		arg := strings.TrimSpace(argv[i])
		switch {
		case arg == "-c" || arg == "--config":
			if i+1 < len(argv) {
				i++
				if matchesFile(argv[i]) {
					return true
				}
			}
		case strings.HasPrefix(arg, "-c="):
			if matchesFile(strings.TrimPrefix(arg, "-c=")) {
				return true
			}
		case strings.HasPrefix(arg, "--config="):
			if matchesFile(strings.TrimPrefix(arg, "--config=")) {
				return true
			}
		case arg == "-C" || arg == "--config-directory":
			if i+1 < len(argv) {
				i++
				if matchesDir(argv[i]) {
					return true
				}
			}
		case strings.HasPrefix(arg, "-C="):
			if matchesDir(strings.TrimPrefix(arg, "-C=")) {
				return true
			}
		case strings.HasPrefix(arg, "--config-directory="):
			if matchesDir(strings.TrimPrefix(arg, "--config-directory=")) {
				return true
			}
		}
	}
	return false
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
