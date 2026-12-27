package cmd

import (
	"strings"
	"testing"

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
