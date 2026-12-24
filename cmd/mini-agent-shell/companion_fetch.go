package main

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mini-agent-shell/egress"
	"mini-agent-shell/panelapi"
)

const (
	pinnedSingboxVersion   = "1.14.11"
	singboxReleaseBase     = "https://github.com/SagerNet/sing-box/releases/download"
	singboxDownloadTimeout = 120 * time.Second
	singboxMaxBinaryBytes  = 200 << 20 // 200 MiB archive extraction safety cap
)

var errCompanionDownloadFailed = errors.New("companion binary download failed")

type singboxAsset struct {
	filename string
	sha256   string
}

// Pinned official static musl Linux builds (zero glibc/shared-lib dependency).
var pinnedSingboxAssets = map[string]singboxAsset{
	"linux/amd64": {
		filename: "sing-box-1.14.11-linux-amd64-musl.tar.gz",
		sha256:   "95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e",
	},
	"linux/arm64": {
		filename: "sing-box-1.14.11-linux-arm64-musl.tar.gz",
		sha256:   "e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a",
	},
}

// Test hooks to allow hermetic unit tests without touching the network or host PATH.
var (
	singboxLookPathFn   = exec.LookPath
	singboxPlatformKey  = func() string { return runtime.GOOS + "/" + runtime.GOARCH }
	singboxAssetMap     = pinnedSingboxAssets
	singboxDownloadBase = singboxReleaseBase
)

func managedSingboxBinaryName() string {
	name := "sing-box-" + pinnedSingboxVersion
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func managedSingboxPath(stateDir string) string {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = "."
	}
	return filepath.Join(stateDir, "bin", managedSingboxBinaryName())
}

// resolveSingboxBinary resolves the companion sing-box executable in priority order:
//  1. Explicit MINI_AGENT_SINGBOX_OUT_BIN override
//  2. Host PATH ("sing-box")
//  3. Managed cache inside $STATE_DIR/bin/sing-box-<pinnedVersion>
//
// If none exist, it returns the managed cache path with needDownload=true.
func resolveSingboxBinary(stateDir string) (binPath string, needDownload bool) {
	if explicit := strings.TrimSpace(os.Getenv("MINI_AGENT_SINGBOX_OUT_BIN")); explicit != "" {
		return explicit, false
	}
	if found, err := singboxLookPathFn("sing-box"); err == nil && found != "" {
		return found, false
	}
	cached := managedSingboxPath(stateDir)
	if info, err := os.Stat(cached); err == nil && !info.IsDir() {
		return cached, false
	}
	return cached, true
}

// needsSingboxCompanion reports whether any referenced outbound in v requires
// the sing-box companion process (as opposed to direct, socks5, native SS AEAD,
// or mieru).
func needsSingboxCompanion(v panelapi.SyncResponse) bool {
	seen := make(map[string]bool, len(v.Outbounds))
	for _, n := range v.Nodes {
		for _, ref := range append([]string{n.OutboundRef}, n.ExtraOutbounds...) {
			if ref == "" || seen[ref] {
				continue
			}
			seen[ref] = true
			o, ok := v.Outbounds[ref]
			if !ok {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(o.Type))
			switch kind {
			case "", "direct", "socks", "socks5", "mieru":
				continue
			case "shadowsocks", "ss":
				if strings.TrimSpace(o.Plugin) == "" && egress.IsNativeSSMethod(cmp.Or(o.Method, o.Cipher)) {
					continue
				}
				return true
			default:
				return true
			}
		}
	}
	return false
}

// ensureSingboxBinary ensures a runnable sing-box binary is available, streaming
// and SHA-256-verifying the pinned official static archive into $STATE_DIR/bin/
// only when neither an override nor host PATH nor versioned cache is present.
func ensureSingboxBinary(ctx context.Context, stateDir string) (string, error) {
	targetPath, needDownload := resolveSingboxBinary(stateDir)
	if !needDownload {
		return targetPath, nil
	}
	if strings.TrimSpace(os.Getenv("MINI_AGENT_DISABLE_AUTO_DOWNLOAD")) == "1" {
		return "", fmt.Errorf("%w: auto-download disabled and sing-box not found", errCompanionDownloadFailed)
	}

	platform := singboxPlatformKey()
	asset, ok := singboxAssetMap[platform]
	if !ok {
		return "", fmt.Errorf("%w: no pinned sing-box asset for %s", errCompanionDownloadFailed, platform)
	}

	downloadURL := strings.TrimSpace(os.Getenv("MINI_AGENT_SINGBOX_DOWNLOAD_URL"))
	if downloadURL == "" {
		downloadURL = strings.TrimRight(singboxDownloadBase, "/") + "/v" + pinnedSingboxVersion + "/" + asset.filename
	}

	binDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return "", fmt.Errorf("%w: mkdir %s: %v", errCompanionDownloadFailed, binDir, err)
	}

	stream, err := panelapi.OpenStreamGET(ctx, downloadURL, "mini-agent-shell/2")
	if err != nil {
		return "", fmt.Errorf("%w: %v", errCompanionDownloadFailed, err)
	}
	defer stream.Close()

	hasher := sha256.New()
	tee := io.TeeReader(stream, hasher)

	gz, err := gzip.NewReader(tee)
	if err != nil {
		return "", fmt.Errorf("%w: gzip header: %v", errCompanionDownloadFailed, err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var tmpPath string
	cleanupTmp := func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}

	foundBin := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanupTmp()
			return "", fmt.Errorf("%w: tar read: %v", errCompanionDownloadFailed, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := path.Base(hdr.Name)
		if base != "sing-box" && base != "sing-box.exe" {
			continue
		}
		tmp, err := os.CreateTemp(binDir, ".sing-box-*.tmp")
		if err != nil {
			cleanupTmp()
			return "", fmt.Errorf("%w: create temp: %v", errCompanionDownloadFailed, err)
		}
		tmpPath = tmp.Name()
		written, copyErr := io.Copy(tmp, io.LimitReader(tr, singboxMaxBinaryBytes+1))
		syncErr := tmp.Sync()
		closeErr := tmp.Close()
		if copyErr != nil {
			cleanupTmp()
			return "", fmt.Errorf("%w: extract sing-box: %v", errCompanionDownloadFailed, copyErr)
		}
		if written == 0 || written > singboxMaxBinaryBytes {
			cleanupTmp()
			return "", fmt.Errorf("%w: unexpected extracted binary size %d", errCompanionDownloadFailed, written)
		}
		if syncErr != nil {
			cleanupTmp()
			return "", fmt.Errorf("%w: sync temp: %v", errCompanionDownloadFailed, syncErr)
		}
		if closeErr != nil {
			cleanupTmp()
			return "", fmt.Errorf("%w: close temp: %v", errCompanionDownloadFailed, closeErr)
		}
		foundBin = true
		break
	}
	if !foundBin {
		cleanupTmp()
		return "", fmt.Errorf("%w: archive does not contain sing-box binary", errCompanionDownloadFailed)
	}

	// Drain any remaining gzip/archive bytes through tee so SHA-256 covers the
	// entire downloaded archive stream.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("%w: read archive tail: %v", errCompanionDownloadFailed, err)
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	expectedHash := strings.ToLower(strings.TrimSpace(asset.sha256))
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedHash)) != 1 {
		cleanupTmp()
		return "", fmt.Errorf("%w: sha256 mismatch (got %s, want %s)", errCompanionDownloadFailed, actualHash, expectedHash)
	}

	if err := os.Chmod(tmpPath, 0o700); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("%w: chmod: %v", errCompanionDownloadFailed, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		cleanupTmp()
		return "", fmt.Errorf("%w: atomic rename: %v", errCompanionDownloadFailed, err)
	}
	tmpPath = ""

	cleanupOldManagedSingbox(binDir, filepath.Base(targetPath))
	return targetPath, nil
}

func cleanupOldManagedSingbox(binDir, keepName string) {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == keepName {
			continue
		}
		if strings.HasPrefix(name, "sing-box-") || strings.HasPrefix(name, ".sing-box-") {
			_ = os.Remove(filepath.Join(binDir, name))
		}
	}
}
