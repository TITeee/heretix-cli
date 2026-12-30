//go:build !windows

package schedule

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAProgramOthersCanReplaceIsNotTrusted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("everything a test makes belongs to root here")
	}
	path := filepath.Join(t.TempDir(), "heretix-cli")
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustedProgram(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("a program of a plain user: err = %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/bin/sh", link); err != nil {
		t.Fatal(err)
	}
	// What the link leads to is run, not the link, which others could turn elsewhere later.
	if got, err := TrustedProgram(link); err != nil || got == link {
		t.Errorf("a link to a program of root's: %q, %v", got, err)
	}
}

func TestADirectoryEverybodyWritesToIsNotTrusted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "heretix-cli")
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := trusted(path, uint32(os.Geteuid())); err == nil || !strings.HasPrefix(err.Error(), dir+" ") {
		t.Errorf("err = %v", err)
	}
}
