package cmd

import (
	"strings"
	"testing"
)

func TestValidRebuildFlags(t *testing.T) {
	for _, c := range []struct {
		image string
		check bool
		base  string
		want  string
	}{
		{"", false, "", ""},
		{"app:1", true, "", ""},
		{"app:1", false, "node:22-slim", ""},
		{"", true, "", "--image"},
		{"", false, "node:22", "--image"},
		{"app:1", false, "Not An Image", "--newest-base"},
		{"app:1", false, "node@sha256:" + strings.Repeat("a", 64), "no tag"},
	} {
		err := validRebuildFlags(c.image, c.check, c.base)
		if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("validRebuildFlags(%q, %v, %q) = %v, want %q", c.image, c.check, c.base, err, c.want)
		}
	}
}
