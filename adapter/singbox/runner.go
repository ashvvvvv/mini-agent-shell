package singbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const defaultCommandTimeout = 15 * time.Second

// Runner abstracts external CLI validation (`sing-box check -c ...`) and
// reload triggering (`systemctl reload sing-box` / `pkill -HUP`) so the
// adapter can be tested thoroughly without requiring a live sing-box daemon.
type Runner interface {
	CheckConfig(ctx context.Context, bin, configPath string) error
	ReloadExternal(ctx context.Context, bin string) error
}

type execRunner struct{}

func (execRunner) CheckConfig(ctx context.Context, bin, configPath string) error {
	_, _, err := runCommand(ctx, bin, "check", "-c", configPath)
	return err
}

func (execRunner) ReloadExternal(ctx context.Context, bin string) error {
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
	// Prefer systemd reload when sing-box.service is active.
	if _, _, err := runCommand(ctx, "systemctl", "is-active", "--quiet", "sing-box"); err == nil {
		if _, _, err := runCommand(ctx, "systemctl", "reload", "sing-box"); err == nil {
			return nil
		}
	}
	// Fallback to SIGHUP via pkill on the sing-box binary name.
	procName := "sing-box"
	if idx := strings.LastIndex(bin, "/"); idx >= 0 && idx+1 < len(bin) {
		procName = bin[idx+1:]
	}
	if _, _, err := runCommand(ctx, "pkill", "-HUP", "-x", procName); err != nil {
		return fmt.Errorf("reload external sing-box (tried systemctl reload sing-box and pkill -HUP -x %s): %w", procName, err)
	}
	return nil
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
