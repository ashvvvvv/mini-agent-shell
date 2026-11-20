package core

import (
	"os"
	"path/filepath"
)

// WriteTempFilePreservingMeta writes data to a new sibling temp file in the
// same directory as targetPath, preserving targetPath's existing file mode and
// (on Unix) UID/GID ownership when targetPath already exists. New files default
// to 0600. The caller is responsible for renaming or removing the returned path.
func WriteTempFilePreservingMeta(targetPath, pattern string, data []byte) (string, error) {
	ref, _ := os.Stat(targetPath)
	return writeTempFileWithMeta(targetPath, pattern, data, ref)
}

// WriteFilePreservingMeta atomically replaces targetPath with data while
// preserving targetPath's existing file permissions and (on Unix) UID/GID.
func WriteFilePreservingMeta(targetPath, pattern string, data []byte) error {
	ref, _ := os.Stat(targetPath)
	return WriteFileWithMeta(targetPath, pattern, data, ref)
}

// WriteFileWithMeta atomically replaces targetPath with data while applying
// the permissions and (on Unix) UID/GID from ref (or 0600 if ref is nil).
func WriteFileWithMeta(targetPath, pattern string, data []byte, ref os.FileInfo) error {
	tmpPath, err := writeTempFileWithMeta(targetPath, pattern, data, ref)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func writeTempFileWithMeta(targetPath, pattern string, data []byte, ref os.FileInfo) (string, error) {
	dir := filepath.Dir(targetPath)
	if pattern == "" {
		pattern = ".mini-agent-shell-*.tmp"
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	perm := os.FileMode(0o600)
	if ref != nil {
		if p := ref.Mode().Perm(); p != 0 {
			perm = p
		}
		if err := preserveFileOwner(tmpPath, ref); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return "", err
	}

	cleanup = false
	return tmpPath, nil
}
