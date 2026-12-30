package remediate

import (
	"strings"
	"testing"
)

func TestCompareRPMFix(t *testing.T) {
	cases := []struct {
		have, fix string
		want      int
	}{
		// Real AlmaLinux 8.10 builds against the fix as Red Hat numbers it.
		{"0:2.4.37-65.module_el8.10.0+4430+d99a02bd.15", "0:2.4.37-65.module+el8.10.0+25622+223086c1.15", 0},
		{"0:2.4.37-65.module_el8.10.0+4332+2bef2e0d.13", "0:2.4.37-65.module+el8.10.0+25622+223086c1.15", -1},
		{"4:4.9.4-40.module_el8.10.0+4434+2cd220d6", "4:4.9.4-40.module+el8.10.0+25615+6af25571", 0},
		{"4:4.9.4-39.module_el8.10.0+4382+a1d09433", "4:4.9.4-40.module+el8.10.0+25615+6af25571", -1},
		{"4:4.9.4-41.module_el8.10.0+4440+2cd220d6", "4:4.9.4-40.module+el8.10.0+25615+6af25571", 1},
		{"1.0-1.module_el8.9.0+4000+aaaaaaaa", "1.0-1.module+el8.10.0+22000+bbbbbbbb", -1},
		// The fix as heretix-api names it, without Red Hat's number.
		{"4:4.9.4-40.module_el8.10.0+4434+2cd220d6", "4:4.9.4-40.module+el8.10.0", 1},
		{"4:4.9.4-39.module_el8.10.0+4382+a1d09433", "4:4.9.4-40.module+el8.10.0", -1},
		// One vendor's own builds: the counter is a real difference.
		{"4:4.9.4-40.module+el8.10.0+25000+aaaaaaaa", "4:4.9.4-40.module+el8.10.0+25615+6af25571", -1},
		{"4:4.9.4-40.module_el8.10.0+4400+aaaaaaaa", "4:4.9.4-40.module_el8.10.0+4433+ea999944", -1},
		// Not module builds.
		{"1:3.2.2-6.el9_5", "1:3.2.2-6.el9_5.1", -1},
		{"1.07-395.el8", "1.07-396.module+el8.10.0+21354+3ad137bb", -1},
	}
	for _, c := range cases {
		if got := CompareRPMFix(c.have, c.fix); got != c.want {
			t.Errorf("CompareRPMFix(%q, %q) = %d, want %d", c.have, c.fix, got, c.want)
		}
	}
}

// AlmaLinux offers the fix under its own build number, and the plan names Red Hat's.
func TestAFixOfferedUnderTheDistributionsOwnBuildNumberIsApplied(t *testing.T) {
	const before = "1:3.2.2-6.module_el8.10.0+4332+2bef2e0d.13"
	const after = "1:3.2.2-6.module_el8.10.0+4430+d99a02bd.15"
	host := func() *fakeHost {
		h := rhel()
		for _, n := range []string{"openssl", "openssl-libs"} {
			h.installed[n] = Installed{Version: before, SourceVersion: before}
			h.upgrades[n] = Installed{Version: after, SourceVersion: after}
		}
		return h
	}
	step := rpmStep("1:3.2.2-6.module+el8.10.0+25622+223086c1.15")

	h := host()
	h.offered = map[string][]string{"openssl": {before, after}, "openssl-libs": {before, after}}
	out, err := newEngine(t, h).Run(t.Context(), planOf(step))
	if err != nil {
		t.Fatal(err)
	}
	if s := out.Steps[0]; s.Status != "applied" || s.Result != ResultFixed || out.ExitCode() != 0 {
		t.Errorf("step = %+v", s)
	}

	// Offered up to an earlier rebuild only: still not the fix.
	h2 := host()
	h2.offered = map[string][]string{"openssl": {before}, "openssl-libs": {before}}
	out2, _ := newEngine(t, h2).Run(t.Context(), planOf(step))
	if s := out2.Steps[0]; s.Status != "skipped" || !strings.HasPrefix(s.Reason, NotOffered) || h2.ran("dnf upgrade") {
		t.Errorf("step = %+v", s)
	}
}
