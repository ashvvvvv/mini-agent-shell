//go:build unix

package core

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// preserveFileOwner copies UID/GID from ref onto path so replacing a host
// daemon's config file (e.g. owned by root:sing-box 0640 or hysteria:hysteria)
// does not lock out a non-root proxy service user (M-02).
//
// When running unprivileged and full chown(uid, gid) fails with EPERM:
//   - If the original file was world-readable (0xx4) or already owned by this
//     UID, best-effort chgrp is tried and replacement proceeds.
//   - If the original file was group-readable (0x4x), group ownership MUST be
//     preserved (via chgrp or matching egid), otherwise an error is returned.
//   - If the original file was owner-only (e.g. 0600) for another UID, an error
//     is returned instead of silently locking out the service user.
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
		if !errors.Is(err, os.ErrPermission) && !errors.Is(err, syscall.EPERM) {
			return err
		}
		perm := ref.Mode().Perm()
		if perm&0o004 != 0 || os.Geteuid() == uid {
			_ = os.Chown(path, -1, gid)
			return nil
		}
		chgrpErr := os.Chown(path, -1, gid)
		if (perm&0o040 != 0) && (chgrpErr == nil || os.Getegid() == gid) {
			return nil
		}
		if chgrpErr != nil {
			return fmt.Errorf("cannot preserve ownership (%d:%d) on restricted mode %04o file %q: %w", uid, gid, perm, path, chgrpErr)
		}
		return fmt.Errorf("cannot preserve owner uid %d on owner-only mode %04o file %q: %w", uid, perm, path, err)
	}
	return nil
}
