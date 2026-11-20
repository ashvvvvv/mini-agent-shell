//go:build unix

package core

import (
	"errors"
	"os"
	"syscall"
)

// preserveFileOwner copies UID/GID from ref onto path so replacing a host
// daemon's config file (e.g. owned by root:sing-box 0640 or hysteria:hysteria)
// does not lock out a non-root proxy service user (M-02).
func preserveFileOwner(path string, ref os.FileInfo) error {
	if ref == nil {
		return nil
	}
	st, ok := ref.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return nil
	}
	uid := int(st.Uid)
	gid := int(st.Gid)
	if err := os.Chown(path, uid, gid); err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) {
			// When running unprivileged, still try preserving group ownership
			// so group-readable 0640 service configs remain accessible.
			_ = os.Chown(path, -1, gid)
			return nil
		}
		return err
	}
	return nil
}
