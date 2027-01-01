package cmd

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/inventory"
)

func TestIncompleteSBOM(t *testing.T) {
	if err := incompleteSBOM(&inventory.Inventory{}, "sbom.json"); err != nil {
		t.Errorf("a complete SBOM gave %v", err)
	}
	err := incompleteSBOM(&inventory.Inventory{FailedCollectors: []string{"rpm", "jar", "rpm"}}, "sbom.json")
	if err == nil {
		t.Fatal("no error for an SBOM that lacks a source")
	}
	for _, want := range []string{"sbom.json is incomplete", "reading rpm, jar failed", "--skip rpm,jar"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is not in %q", want, err)
		}
	}
}

// A file that could not be read ends collect with an error too, but only after the SBOM is written.
func TestCollectFailsWhenAFileCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lock, []byte(`{"packages": {`), 0o644); err != nil {
		t.Fatal(err)
	}
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)

	inv, err := collector.CollectAll(dir, nil, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = incompleteSBOM(inv, "sbom.json")
	if err == nil || !strings.Contains(err.Error(), "1 file could not be read") || !strings.Contains(err.Error(), "--skip npm") {
		t.Errorf("collect's error = %v", err)
	}

	// remediate goes on: one damaged file must not hold back the updates of the OS.
	if _, err := collectHost(dir); err != nil {
		t.Errorf("remediate stopped: %v", err)
	}
}
