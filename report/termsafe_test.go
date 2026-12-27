package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/checker"
	"github.com/TITeee/heretix-cli/detector"
	"github.com/TITeee/heretix-cli/inventory"
)

// Names in a scanned directory, and texts from the API, must not reach the terminal as
// escape sequences, nor start a line of their own.
func TestTablesShowControlCharactersWrittenOut(t *testing.T) {
	const bad = "x\x1b[2K\ny"
	result := &checker.CheckResult{Hostname: bad, Errors: []string{bad}, Results: []checker.PackageResult{{
		Package: "p" + bad, Version: "1\x1b", Ecosystem: "npm", Location: bad,
		Vulnerabilities: []checker.Vulnerability{{ExternalID: "CVE\x1b", Source: "o\x1b", Summary: "two\n  words \x1b[31m", CvssScore: 5}},
	}}}
	var b bytes.Buffer
	PrintTable(&b, &inventory.Inventory{Packages: []inventory.Package{{Name: "a", Source: bad}}}, result, bad)
	PrintFindings(&b, []detector.Finding{{Type: "glassworm", File: "f" + bad, Severity: "HIGH", Detail: bad}})
	PrintTable(&b, &inventory.Inventory{}, &checker.CheckResult{Errors: []string{bad}}, "s")
	out := b.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\ny") {
		t.Errorf("a control character got through:\n%q", out)
	}
	for _, want := range []string{`Host:       x\x1b[2K\ny`, `fx\x1b[2K\ny`, `two words \x1b[31m`} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}
