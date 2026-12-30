package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/management"
)

// The answers of a heretix-management that scans after an import, one with scans paused, and an
// older one that says nothing about a scan.
func TestDescribeUploadScan(t *testing.T) {
	for body, want := range map[string]string{
		`{"id":"a","scan":{"queued":true}}`:                       "in the background now",
		`{"id":"a","scan":{"paused":true,"message":"\u001b[2J"}}`: "are paused",
		`{"id":"a"}`: "next scheduled scan",
	} {
		var asset management.Asset
		if err := json.Unmarshal([]byte(body), &asset); err != nil {
			t.Fatal(err)
		}
		got := describeUploadScan(asset.Scan)
		if !strings.Contains(got, want) || strings.Contains(got, "\x1b") {
			t.Errorf("%s: got %q, want it to contain %q", body, got, want)
		}
	}
}
