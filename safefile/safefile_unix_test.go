//go:build unix

package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSpecialFilesAreRefusedAtOnce(t *testing.T) {
	dir := t.TempDir()
	pipe, zero := filepath.Join(dir, "x\x1b[2K.json"), filepath.Join(dir, "zero.json")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, p := range []string{pipe, zero} {
			if _, err := ReadFile(p); err == nil {
				t.Errorf("%q was read", p)
			}
			if f, err := Open(p); err == nil {
				f.Close()
				t.Errorf("%q was opened", p)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for a special file")
	}
	w := SkippedWarning("")
	if !strings.Contains(w, "2 files were not read") || strings.Contains(w, "\x1b") {
		t.Errorf("warning %q", w)
	}
}

// A name that was a regular file when looked at can be a pipe when opened: the open
// itself must not wait either.
func TestOpeningAPipeDoesNotWait(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "p")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if f, err := os.OpenFile(pipe, os.O_RDONLY|openFlags, 0); err == nil {
			f.Close()
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the open waits for a writer")
	}
}

func TestFilesWithoutPermissionAreReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file modes do not stop root")
	}
	SkippedWarning("")
	path := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(path, []byte("{}"), 0); err != nil {
		t.Fatal(err)
	}
	for range 2 { // read by several collectors, told once
		if _, err := ReadFile(path); err == nil {
			t.Fatal("the file could be read")
		}
	}
	if w := SkippedWarning(""); !strings.Contains(w, "1 file was not read") || !strings.Contains(w, "permission denied") {
		t.Errorf("warning = %q", w)
	}
}
