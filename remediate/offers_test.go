package remediate

import (
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/management"
)

func withTargets(s management.Step, versions ...string) management.Step {
	for _, v := range versions {
		s.Fix.Targets = append(s.Fix.Targets, struct {
			From    string `json:"from"`
			Version string `json:"version"`
		}{Version: v})
	}
	return s
}

// The nightly run applies known exploited fixes only, and still says of the others what the
// repositories have, without touching them.
func TestTheRepositoriesAreAskedAboutWhatTheFilterLeavesOut(t *testing.T) {
	h := ubuntu()
	h.offered = map[string][]string{
		"libssl3t64": {"3.0.13-0ubuntu3.5"}, "openssl": {"3.0.13-0ubuntu3.5"}, "sudo": {"1.9.15p5-3ubuntu5"},
	}
	e := newEngine(t, h)
	e.Filter = Filter{OnlyKEV: true}
	sudoFix := "1.9.15p5-3ubuntu5.24.04.1"
	out, err := e.Run(t.Context(), planOf(
		debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high"),
		withTargets(debStep("sudo", []string{"sudo"}, sudoFix, 0, "high"), "1.9.15p5-3ubuntu5.1", sudoFix, "$(x)"),
	))
	if err != nil {
		t.Fatal(err)
	}
	if s := out.Steps[0]; s.Status != "applied" || s.Result != ResultFixed || s.NotOffered {
		t.Errorf("openssl = %+v", s)
	}
	s := out.Steps[1]
	if s.Status != "skipped" || !strings.Contains(s.Reason, "--only kev") || !s.NotOffered || s.Newest != "1.9.15p5-3ubuntu5" || s.Needs != sudoFix {
		t.Errorf("sudo = %+v", s)
	}
	if !out.RepositoriesAsked || h.installed["sudo"].Version != "1.9.15p5-3ubuntu5" {
		t.Errorf("asked %v, sudo %v", out.RepositoriesAsked, h.installed["sudo"])
	}
	for _, c := range h.argvs() {
		if strings.HasPrefix(c, "apt-get install") && strings.Contains(c, "sudo") {
			t.Errorf("an update left out was tried: %s", c)
		}
	}
}

// With nothing to apply the run used to stop there; asking the repositories must not make it fail.
func TestLookingAtWhatIsLeftOutNeverFailsTheRun(t *testing.T) {
	plan := planOf(debStep("sudo", []string{"sudo"}, "1.9.15p5-3ubuntu5.24.04.1", 0, "high"))
	for name, breakIt := range map[string]func(*fakeHost){
		"package lists": func(h *fakeHost) { h.failUpd = true },
		"repositories":  func(h *fakeHost) { h.failAvail = true },
	} {
		h := ubuntu()
		breakIt(h)
		e := newEngine(t, h)
		e.Filter = Filter{OnlyKEV: true}
		out, err := e.Run(t.Context(), plan)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if out.RepositoriesAsked || out.Steps[0].NotOffered || out.ExitCode() != 0 {
			t.Errorf("%s: asked %v, step %+v, exit %d", name, out.RepositoriesAsked, out.Steps[0], out.ExitCode())
		}
	}
}

func TestNothingToLookUpCountsAsAsked(t *testing.T) {
	h := ubuntu()
	out, err := newEngine(t, h).Run(t.Context(), planOf(debStep("sudo", []string{"sudo"}, "1.9.15p5-3ubuntu5", 0, "high")))
	if err != nil || !out.RepositoriesAsked || h.ran("apt-get") {
		t.Errorf("asked %v, err %v, calls %q", out.RepositoriesAsked, err, h.argvs())
	}
}

func TestTheNewestVersionsAreGivenOnceAndWithoutAnEmptyEpoch(t *testing.T) {
	h := rhel()
	h.offered = map[string][]string{"openssl": {"0:3.2.2-6.el9_5"}, "openssl-libs": {"0:3.2.2-6.el9_5", "0:3.2.2-5.el9_5"}}
	out, err := newEngine(t, h).Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil || !out.Steps[0].NotOffered || out.Steps[0].Newest != "3.2.2-6.el9_5" {
		t.Errorf("err %v, step %+v", err, out.Steps[0])
	}
}
