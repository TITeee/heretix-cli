package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadsRegularFilesAndLinksToThem(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	if err := os.WriteFile(file, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []string{file}
	if err := os.Symlink(file, link); err == nil { // needs a privilege on Windows
		paths = append(paths, link)
	}
	for _, p := range paths {
		if data, err := ReadFile(p); err != nil || string(data) != "text" {
			t.Errorf("ReadFile(%s) = %q, %v", p, data, err)
		}
	}
	if w := SkippedWarning(""); w != "" {
		t.Errorf("unexpected warning %q", w)
	}
}

func TestAbsentFilesAndDirectoriesAreNotReported(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadFile(filepath.Join(dir, "none")); !os.IsNotExist(err) {
		t.Errorf("err = %v, want not exist", err)
	}
	if _, err := ReadFile(dir); err == nil {
		t.Error("a directory was read")
	}
	if w := SkippedWarning(""); w != "" {
		t.Errorf("unexpected warning %q", w)
	}
}

func TestReadFileIsBounded(t *testing.T) {
	maxSize = 1 << 20
	defer func() { maxSize = MaxSize }()
	root := t.TempDir()
	for name, size := range map[string]int64{"fits": 1 << 20, "over": 1<<20 + 1} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
		for range 2 { // told once, however often it is read
			data, err := ReadFile(path)
			if fits := size <= maxSize; fits != (err == nil) || fits && int64(len(data)) != size {
				t.Errorf("%s: %d bytes, %v", name, len(data), err)
			}
		}
	}
	w := SkippedWarning(root)
	if !strings.Contains(w, "1 file was not read") || !strings.Contains(w, "larger than 1 MiB") || strings.Contains(w, root) {
		t.Errorf("warning %q", w)
	}
	if again := SkippedWarning(root); again != "" {
		t.Errorf("told twice: %q", again)
	}
}
