package core

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFilePreservingMetaRetainsModeAndReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "service.json")

	if err := os.WriteFile(target, []byte(`{"v":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o640); err != nil {
			t.Fatal(err)
		}
	}

	if err := WriteFilePreservingMeta(target, ".test-*.json", []byte(`{"v":2}`)); err != nil {
		t.Fatalf("WriteFilePreservingMeta: %v", err)
	}

	gotBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != `{"v":2}` {
		t.Fatalf("content = %q, want {\"v\":2}", gotBytes)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("M-02 VIOLATION: expected preserved perm 0640, got %04o", fi.Mode().Perm())
		}
	}
}
