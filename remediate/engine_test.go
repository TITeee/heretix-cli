package remediate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/management"
)

// fakeHost is a machine with a package manager: what is installed, what an upgrade would install.
type fakeHost struct {
	manager   string
	installed map[string]Installed
	upgrades  map[string]Installed // what an upgrade turns the package into
	failApply bool
	failUpd   bool
	// offered is what the repositories have of each package; nil answers as if the present version
	// were still there. failAvail makes the query fail.
	offered   map[string][]string
	failAvail bool
	// tx is dnf's last transaction id: an upgrade that changes something makes a new one.
	tx    int
	calls []Command
	// goneAfterApply are packages an upgrade takes away (replaced by another).
	goneAfterApply []string
	// translated is a host set to another language: dnf's labels are in it unless asked otherwise.
	translated bool
}

// available answers apt-cache madison and dnf repoquery.
func (f *fakeHost) available(c Command, names []string) Result {
	if f.failAvail {
		return Result{ExitCode: 1, Output: "Error: Failed to download metadata"}
	}
	var b strings.Builder
	for _, n := range names {
		versions := f.offered[n]
		if f.offered == nil {
			versions = []string{f.installed[n].Version, f.upgrades[n].Version}
		}
		for _, v := range versions {
			if c.Argv[0] == "apt-cache" {
				b.WriteString("  " + n + " | " + v + " | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n")
			} else {
				b.WriteString(n + "\t" + v + "\n")
			}
		}
	}
	return Result{Output: b.String(), Duration: time.Second}
}

func (f *fakeHost) Run(_ context.Context, c Command) (Result, error) {
	f.calls = append(f.calls, c)
	ok := Result{ExitCode: 0, Duration: time.Second}
	has := func(flag string) bool {
		for _, a := range c.Argv {
			if a == flag {
				return true
			}
		}
		return false
	}
	switch c.Argv[0] {
	case "apt-cache":
		return f.available(c, c.Argv[2:]), nil
	case "dpkg-query":
		var b strings.Builder
		for _, n := range c.Argv[4:] {
			if p, in := f.installed[n]; in {
				b.WriteString(n + "\tii \t" + p.Version + "\t" + p.SourceVersion + "\n")
			}
		}
		ok.Output = b.String()
		return ok, nil
	case "rpm":
		var b strings.Builder
		for _, n := range c.Argv[4:] {
			if p, in := f.installed[n]; in {
				b.WriteString(n + "\t" + p.Version + "\tx86_64\n")
			} else {
				b.WriteString("package " + n + " is not installed\n")
			}
		}
		ok.Output = b.String()
		return ok, nil
	case "apt-get":
		if has("update") {
			if f.failUpd {
				return Result{ExitCode: 100, Output: "E: could not resolve host"}, nil
			}
			return ok, nil
		}
		if has("--simulate") {
			return ok, nil
		}
		return f.apply(c), nil
	case "dnf":
		if has("check-update") {
			ok.ExitCode = 100
			return ok, nil
		}
		if has("history") {
			if f.tx == 0 {
				return Result{ExitCode: 1, Output: "No transaction which manipulates package exists."}, nil
			}
			label := "Transaction ID"
			if f.translated && !(slices.Contains(c.Env, "LC_ALL=C") && slices.Contains(c.Env, "LANGUAGE=C")) {
				label = "トランザクション ID"
			}
			ok.Output = fmt.Sprintf("%s : %d\nBegin time     : now\n", label, f.tx)
			return ok, nil
		}
		if has("repoquery") {
			return f.available(c, c.Argv[5:]), nil
		}
		return f.apply(c), nil
	}
	return Result{ExitCode: 127}, nil
}

func (f *fakeHost) apply(c Command) Result {
	if f.failApply {
		return Result{ExitCode: 1, Output: "E: Unable to locate package"}
	}
	changed := false
	for _, n := range f.goneAfterApply {
		delete(f.installed, n)
	}
	for _, a := range c.Argv {
		if up, ok := f.upgrades[a]; ok {
			if old, there := f.installed[a]; there && old != up {
				f.installed[a] = up
				changed = true
			}
		}
	}
	if changed {
		f.tx++
	}
	return Result{ExitCode: 0, Output: "Upgraded.\n", Duration: 2 * time.Second}
}

func (f *fakeHost) argvs() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, strings.Join(c.Argv, " "))
	}
	return out
}

func (f *fakeHost) ran(prefix string) bool {
	for _, a := range f.argvs() {
		if strings.HasPrefix(a, prefix) {
			return true
		}
	}
	return false
}

func newEngine(t *testing.T, h *fakeHost) *Engine {
	t.Helper()
	log, err := OpenRunLog(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return &Engine{Host: &Host{Runner: h, Manager: h.manager}, Log: log, Apply: true}
}

func debStep(src string, pkgs []string, fix string, kev int, sev string) management.Step {
	s := management.Step{Key: src, SourcePackage: src, Manager: "apt", Packages: pkgs}
	if fix != "" {
		s.Fix.DebSourceVersion = &fix
	}
	s.Findings.Total, s.Findings.KEV, s.Findings.MaxSeverity = kev+1, kev, sev
	s.Restart.Known, s.Restart.Services = true, []string{"nginx.service"}
	return s
}

func planOf(steps ...management.Step) *management.Plan {
	return &management.Plan{Schema: 1, Asset: management.PlanAsset{Hostname: "web-01"}, Steps: steps}
}

func ubuntu() *fakeHost {
	return &fakeHost{
		manager: ManagerAPT,
		installed: map[string]Installed{
			"libssl3t64": {Version: "3.0.13-0ubuntu3.4", SourceVersion: "3.0.13-0ubuntu3.4"},
			"openssl":    {Version: "3.0.13-0ubuntu3.4", SourceVersion: "3.0.13-0ubuntu3.4"},
			"sudo":       {Version: "1.9.15p5-3ubuntu5", SourceVersion: "1.9.15p5-3ubuntu5"},
		},
		upgrades: map[string]Installed{
			"libssl3t64": {Version: "3.0.13-0ubuntu3.5", SourceVersion: "3.0.13-0ubuntu3.5"},
			"openssl":    {Version: "3.0.13-0ubuntu3.5", SourceVersion: "3.0.13-0ubuntu3.5"},
			"sudo":       {Version: "1.9.15p5-3ubuntu5.24.04.1", SourceVersion: "1.9.15p5-3ubuntu5.24.04.1"},
		},
	}
}

func TestApplyUpgradesOnlyInstalledPackagesAndChecksThem(t *testing.T) {
	h := ubuntu()
	e := newEngine(t, h)
	// openssl-libs is in the plan but not installed here: it is never named in a command.
	out, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"libssl3t64", "openssl", "openssl-extra"}, "3.0.13-0ubuntu3.5", 1, "high")))
	if err != nil {
		t.Fatal(err)
	}
	argvs := h.argvs()
	wantApply := "apt-get install --only-upgrade -y -o Dpkg::Options::=--force-confold libssl3t64 openssl"
	if !h.ran(wantApply) {
		t.Errorf("no apply command %q in %q", wantApply, argvs)
	}
	for _, a := range argvs {
		if strings.Contains(a, "openssl-extra") && !strings.HasPrefix(a, "dpkg-query") {
			t.Errorf("a package that is not installed reached a command: %s", a)
		}
	}
	// The commands are an update, a trial, the apply; and nothing restarts.
	if !h.ran("apt-get update") || !h.ran("apt-get install --only-upgrade --simulate") {
		t.Errorf("missing update or trial: %q", argvs)
	}
	for _, c := range h.calls {
		if c.Argv[0] == "apt-get" && c.Argv[1] == "install" {
			if !slicesContain(c.Env, "NEEDRESTART_MODE=l") || !slicesContain(c.Env, "DEBIAN_FRONTEND=noninteractive") {
				t.Errorf("apt-get install without the environment that keeps it from restarting services: %v", c.Env)
			}
		}
	}
	if out.ExitCode() != 0 || out.ResultName() != "all-fixed" {
		t.Errorf("result = %s, exit %d", out.ResultName(), out.ExitCode())
	}
	s := out.Steps[0]
	if s.Status != "applied" || s.Result != ResultFixed || len(s.Packages) != 2 || s.Packages[0].After != "3.0.13-0ubuntu3.5" {
		t.Errorf("step = %+v", s)
	}
	if s.Record == "" || !strings.Contains(s.Record, "/var/log/apt/history.log") {
		t.Errorf("record = %q", s.Record)
	}
	services, processes, reboot := out.Restarts()
	if len(services) != 1 || services[0] != "nginx.service" || len(processes) != 0 || reboot {
		t.Errorf("restarts = %v %v %v", services, processes, reboot)
	}
}

func TestCheckModeChangesNothing(t *testing.T) {
	h := ubuntu()
	e := newEngine(t, h)
	e.Apply = false
	out, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high")))
	if err != nil {
		t.Fatal(err)
	}
	if h.ran("apt-get install --only-upgrade -y") {
		t.Errorf("check mode ran an upgrade: %q", h.argvs())
	}
	if !h.ran("apt-get install --only-upgrade --simulate") {
		t.Errorf("check mode should try the update: %q", h.argvs())
	}
	if out.Mode != "check" || out.ResultName() != "checked" || out.ExitCode() != 0 || out.Steps[0].Status != "ready" {
		t.Errorf("outcome = %+v (%s)", out, out.ResultName())
	}
	if h.installed["openssl"].Version != "3.0.13-0ubuntu3.4" {
		t.Error("a package changed")
	}
}

func TestStepsAreSkippedWithAReason(t *testing.T) {
	h := ubuntu()
	h.installed["curl"] = Installed{Version: "8.5.0-2ubuntu10.6", SourceVersion: "8.5.0-2ubuntu10.6"}
	e := newEngine(t, h)
	e.Filter = Filter{OnlyKEV: true}
	dnfStep := debStep("kernel", []string{"kernel"}, "", 0, "high")
	dnfStep.Manager = "dnf"
	plan := planOf(
		debStep("openssl", []string{"libssl3t64"}, "3.0.13-0ubuntu3.5", 1, "high"),  // kept
		debStep("sudo", []string{"sudo"}, "1.9.15p5-3ubuntu5.24.04.1", 0, "medium"), // no KEV
		dnfStep, // another manager
		debStep("curl", []string{"curl"}, "8.5.0-2ubuntu10.6", 1, "high"),    // already at the fix
		debStep("gone", []string{"no-such-package"}, "1.0-1", 1, "high"),     // not installed
		debStep("odd", []string{"--evil", "a b", "x;y"}, "1.0-1", 1, "high"), // no plain name
	)
	out, err := e.Run(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range out.Steps {
		got[s.SourcePackage] = s.Status + ": " + s.Reason
	}
	want := map[string]string{
		"openssl": "applied: ",
		"sudo":    "skipped: no known-exploited finding (--only kev)",
		"kernel":  "skipped: no known-exploited finding (--only kev)",
		"curl":    "skipped: already at the fix",
		"gone":    "skipped: none of its packages is installed any more",
		"odd":     "skipped: no package name this host can take",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, a := range h.argvs() {
		for _, bad := range []string{"--evil", "a b", "x;y", "no-such-package"} {
			if strings.Contains(a, bad) && !strings.HasPrefix(a, "dpkg-query") {
				t.Errorf("%q reached a command: %s", bad, a)
			}
		}
	}
	// With the filter off, the manager mismatch shows as its own reason.
	e2 := newEngine(t, ubuntu())
	e2.Filter = Filter{}
	out2, _ := e2.Run(t.Context(), planOf(dnfStep))
	if out2.Steps[0].Reason != "the plan is for dnf; this host uses apt" {
		t.Errorf("reason = %q", out2.Steps[0].Reason)
	}
}

func TestAnUpdateThatDoesNotReachTheFixIsReported(t *testing.T) {
	h := ubuntu()
	// The repositories list the fix, yet the upgrade installs a version still below it (a pin, a
	// mirror that changed in between): the check after the update is what catches it.
	h.upgrades["openssl"] = Installed{Version: "3.0.13-0ubuntu3.4+esm1", SourceVersion: "3.0.13-0ubuntu3.4+esm1"}
	h.offered = map[string][]string{"openssl": {"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5"}}
	e := newEngine(t, h)
	out, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"openssl"}, "3.0.13-0ubuntu3.5", 1, "high")))
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode() != 1 || out.ResultName() != "not-all-fixed" || out.Steps[0].Result != ResultNotFixed || out.Steps[0].Packages[0].Result != ResultNotFixed {
		t.Errorf("outcome = %+v (%s, exit %d)", out.Steps[0], out.ResultName(), out.ExitCode())
	}
}

func TestAFailedCommandMarksTheStepFailed(t *testing.T) {
	h := ubuntu()
	h.failApply = true
	e := newEngine(t, h)
	out, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"openssl"}, "3.0.13-0ubuntu3.5", 1, "high")))
	if err != nil {
		t.Fatal(err)
	}
	if out.Steps[0].Status != "failed" || !strings.Contains(out.Steps[0].Reason, "exit 1") || out.ExitCode() != 1 {
		t.Errorf("step = %+v, exit %d", out.Steps[0], out.ExitCode())
	}
}

func TestDecliningChangesNothing(t *testing.T) {
	h := ubuntu()
	e := newEngine(t, h)
	asked := 0
	e.Confirm = func(ready []StepResult) bool { asked++; return false }
	out, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"openssl"}, "3.0.13-0ubuntu3.5", 1, "high")))
	if err != nil {
		t.Fatal(err)
	}
	if asked != 1 || !out.Declined || out.ResultName() != "declined" || h.ran("apt-get install --only-upgrade -y") {
		t.Errorf("asked %d, declined %v, calls %q", asked, out.Declined, h.argvs())
	}
}

func TestAnUnreachablePackageListStopsTheRun(t *testing.T) {
	h := ubuntu()
	h.failUpd = true
	e := newEngine(t, h)
	_, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"openssl"}, "3.0.13-0ubuntu3.5", 1, "high")))
	if err == nil || h.ran("apt-get install --only-upgrade -y") {
		t.Errorf("err = %v, calls %q", err, h.argvs())
	}
}

func TestAKernelMetapackageIsJudgedByItsChange(t *testing.T) {
	h := &fakeHost{
		manager:   ManagerAPT,
		installed: map[string]Installed{"linux-image-amd64": {Version: "6.12.74-2", SourceVersion: "6.12.74-2"}},
		upgrades:  map[string]Installed{"linux-image-amd64": {Version: "6.12.121-1", SourceVersion: "6.12.121-1"}},
	}
	e := newEngine(t, h)
	step := debStep("linux", []string{"linux-image-amd64"}, "", 1, "high")
	step.Reboot = true
	out, err := e.Run(t.Context(), planOf(step))
	if err != nil {
		t.Fatal(err)
	}
	if out.Steps[0].Result != ResultUpdated || out.Steps[0].Packages[0].Result != ResultUpdated || out.ExitCode() != 0 {
		t.Errorf("step = %+v", out.Steps[0])
	}
	if _, _, reboot := out.Restarts(); !reboot {
		t.Error("a reboot should be reported for a kernel")
	}
}

func rhel() *fakeHost {
	return &fakeHost{
		manager: ManagerDNF,
		tx:      46,
		installed: map[string]Installed{
			"openssl":      {Version: "1:3.2.2-6.el9_5", SourceVersion: "1:3.2.2-6.el9_5"},
			"openssl-libs": {Version: "1:3.2.2-6.el9_5", SourceVersion: "1:3.2.2-6.el9_5"},
		},
		upgrades: map[string]Installed{
			"openssl":      {Version: "1:3.2.2-6.el9_5.1", SourceVersion: "1:3.2.2-6.el9_5.1"},
			"openssl-libs": {Version: "1:3.2.2-6.el9_5.1", SourceVersion: "1:3.2.2-6.el9_5.1"},
		},
	}
}

func rpmStep(fix string) management.Step {
	s := management.Step{Key: "openssl", SourcePackage: "openssl", Manager: "dnf", Packages: []string{"openssl", "openssl-libs"}}
	s.Fix.Targets = []struct {
		From    string `json:"from"`
		Version string `json:"version"`
	}{{From: "1:3.2.2-6.el9_5", Version: fix}, {From: "x", Version: "1:3.2.2-1.el9"}}
	s.Findings.Total, s.Findings.KEV, s.Findings.MaxSeverity = 2, 1, "critical"
	return s
}

func TestDnfAppliesAndRecordsTheTransaction(t *testing.T) {
	h := rhel()
	e := newEngine(t, h)
	out, err := e.Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil {
		t.Fatal(err)
	}
	if !h.ran("dnf check-update openssl openssl-libs") || !h.ran("dnf upgrade -y --setopt=exit_on_lock=True openssl openssl-libs") {
		t.Errorf("commands = %q", h.argvs())
	}
	if h.ran("apt-get") {
		t.Error("an apt command ran on a dnf host")
	}
	s := out.Steps[0]
	// check-update exits 100 when there are updates: that is not a failure.
	if s.Status != "applied" || s.Result != ResultFixed || out.ExitCode() != 0 {
		t.Errorf("step = %+v", s)
	}
	if !strings.Contains(s.Record, "dnf transaction 47") || !strings.Contains(s.Record, "dnf history undo 47") {
		t.Errorf("record = %q", s.Record)
	}
}

// On a host set to Japanese, dnf writes "トランザクション ID": the id was not found, and the run
// said the update had no transaction, with no command to undo it.
func TestDnfTransactionIsReadOnAHostInAnotherLanguage(t *testing.T) {
	h := rhel()
	h.translated = true
	out, err := newEngine(t, h).Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil {
		t.Fatal(err)
	}
	if s := out.Steps[0]; !strings.Contains(s.Record, "dnf history undo 47") {
		t.Errorf("record = %q", s.Record)
	}
}

func TestDnfAlreadyAtTheFixIsSkipped(t *testing.T) {
	h := rhel()
	h.installed["openssl"] = Installed{Version: "1:3.2.2-6.el9_5.1"}
	h.installed["openssl-libs"] = Installed{Version: "1:3.2.2-7.el9"}
	e := newEngine(t, h)
	out, _ := e.Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if out.Steps[0].Status != "skipped" || out.Steps[0].Reason != "already at the fix" || h.ran("dnf upgrade") {
		t.Errorf("step = %+v, calls %q", out.Steps[0], h.argvs())
	}
}

// nss and nspr are built from one source, each with versions of its own.
func nssStep() management.Step {
	s := management.Step{Key: "nss", SourcePackage: "nss", Manager: "dnf", Packages: []string{"nspr", "nss", "nss-tools"},
		Installed: []management.StepPackage{{Name: "nspr", Version: "4.39.0-5.el9_6"}, {Name: "nss", Version: "3.124.0-5.el9_6"}, {Name: "nss-tools", Version: "1.0-5.el9_6"}}}
	s.Fix.Targets = []struct {
		From    string `json:"from"`
		Version string `json:"version"`
	}{{From: "3.124.0-5.el9_6", Version: "0:3.124.0-8.el9_8"}, {From: "4.39.0-5.el9_6", Version: "0:4.39.0-8.el9_8"}}
	s.Findings.Total, s.Findings.MaxSeverity = 2, "high"
	return s
}

func nssHost() *fakeHost {
	return &fakeHost{
		manager:   ManagerDNF,
		installed: map[string]Installed{"nspr": {Version: "0:4.39.0-5.el9_6"}, "nss": {Version: "0:3.124.0-5.el9_6"}, "nss-tools": {Version: "0:1.0-5.el9_6"}},
		upgrades:  map[string]Installed{"nspr": {Version: "0:4.39.0-8.el9_8"}, "nss": {Version: "0:3.124.0-8.el9_8"}},
	}
}

func TestEachPackageIsHeldToItsOwnFix(t *testing.T) {
	h := nssHost()
	out, err := newEngine(t, h).Run(t.Context(), planOf(nssStep()))
	if err != nil {
		t.Fatal(err)
	}
	s := out.Steps[0]
	if s.Result != ResultFixed || out.ExitCode() != 0 {
		t.Errorf("step = %+v, exit %d", s, out.ExitCode())
	}
	want := map[string][2]string{"nspr": {"0:4.39.0-8.el9_8", ResultFixed}, "nss": {"0:3.124.0-8.el9_8", ResultFixed}, "nss-tools": {"", ResultUnchanged}}
	for _, p := range s.Packages {
		if want[p.Name] != [2]string{p.Needs, p.Result} {
			t.Errorf("%s = %+v, want %v", p.Name, p, want[p.Name])
		}
	}

	again, _ := newEngine(t, h).Run(t.Context(), planOf(nssStep()))
	if s := again.Steps[0]; s.Status != "skipped" || s.Reason != "already at the fix" {
		t.Errorf("second run = %+v", s)
	}
}

func TestOnePackageBelowItsOwnFixIsNotFixed(t *testing.T) {
	h := nssHost()
	delete(h.upgrades, "nss")
	h.offered = map[string][]string{"nspr": {"0:4.39.0-8.el9_8"}, "nss": {"0:3.124.0-5.el9_6"}, "nss-tools": {"0:1.0-5.el9_6"}}
	out, _ := newEngine(t, h).Run(t.Context(), planOf(nssStep()))
	if s := out.Steps[0]; s.Result != ResultNotFixed || out.ExitCode() != 1 {
		t.Errorf("step = %+v, exit %d", s, out.ExitCode())
	}
}

func TestAFixOnOfferIsFoundPerPackage(t *testing.T) {
	// nspr is at its fix already, so only nss is asked for, whose fix is far below nspr's version.
	h := nssHost()
	h.installed["nspr"] = Installed{Version: "0:4.39.0-8.el9_8"}
	out, _ := newEngine(t, h).Run(t.Context(), planOf(nssStep()))
	if s := out.Steps[0]; s.Status != "applied" || s.Result != ResultFixed {
		t.Errorf("step = %+v", s)
	}
}

func TestAKernelIsHeldToTheHighestTarget(t *testing.T) {
	s := management.Step{SourcePackage: "kernel", Manager: "dnf", Reboot: true, Installed: []management.StepPackage{{Name: "kernel-core", Version: "5.14.0-3.el9"}}}
	s.Fix.Targets = []struct {
		From    string `json:"from"`
		Version string `json:"version"`
	}{{From: "5.14.0-1.el9", Version: "5.14.0-4.el9"}, {From: "5.14.0-2.el9", Version: "5.14.0-5.el9"}}
	if got := fixesOf(ManagerDNF, s, []string{"kernel-core"})["kernel-core"]; got != "5.14.0-5.el9" {
		t.Errorf("fix = %q", got)
	}
}

type rpmOutput string

func (o rpmOutput) Run(context.Context, Command) (Result, error) {
	return Result{Output: string(o)}, nil
}

func TestThePackageFurthestBehindCountsAcrossArchitectures(t *testing.T) {
	h := &Host{Manager: ManagerDNF, Runner: rpmOutput("nspr\t0:4.39.0-8.el9_8\ti686\nnspr\t0:4.39.0-5.el9_6\tx86_64\n" +
		"kernel-core\t0:5.14.0-1.el9\tx86_64\nkernel-core\t0:5.14.0-10.el9\tx86_64\nkernel-core\t0:5.14.0-9.el9\tx86_64\npackage gone is not installed\n")}
	have, err := h.QueryInstalled(t.Context(), []string{"nspr", "kernel-core", "gone"})
	if err != nil {
		t.Fatal(err)
	}
	if len(have) != 2 || have["nspr"].Version != "0:4.39.0-5.el9_6" || have["kernel-core"].Version != "0:5.14.0-10.el9" {
		t.Errorf("installed = %+v", have)
	}
}

func TestAStepWhosePackagesAreGoneIsNeitherFixedNorFailed(t *testing.T) {
	h := ubuntu()
	h.goneAfterApply = []string{"sudo"}
	out, _ := newEngine(t, h).Run(t.Context(), planOf(debStep("sudo", []string{"sudo"}, "1.9.15p5-3ubuntu5.24.04.1", 0, "high")))
	if s := out.Steps[0]; s.Result != ResultNotThere || out.ExitCode() != 0 {
		t.Errorf("step = %+v, exit %d", s, out.ExitCode())
	}
}

func TestPackagesLeftOutAreNamed(t *testing.T) {
	h := ubuntu()
	step := debStep("openssl", []string{"openssl", "bad;name"}, "3.0.13-0ubuntu3.5", 0, "high")
	step.LeftOut = []string{"odd name"}
	out, _ := newEngine(t, h).Run(t.Context(), planOf(step))
	if got := out.Steps[0].LeftOut; !slices.Equal(got, []string{"odd name", "bad;name"}) {
		t.Errorf("left out = %q", got)
	}
	for _, c := range h.argvs() {
		if strings.Contains(c, "bad;name") {
			t.Errorf("command names it: %s", c)
		}
	}
}

func TestCommandsDoNotGetTheClisOwnCredentials(t *testing.T) {
	t.Setenv("HERETIX_MANAGEMENT_TOKEN", "hx_secret")
	t.Setenv("HERETIX_API_KEY", "key")
	t.Setenv("DNF_VAR_token", "repo")
	res, err := ExecRunner{}.Run(t.Context(), Command{Argv: []string{"env"}, Env: []string{"NEEDRESTART_MODE=l"}})
	if err != nil {
		t.Skipf("env: %v", err)
	}
	if strings.Contains(res.Output, "HERETIX_MANAGEMENT_TOKEN") || strings.Contains(res.Output, "HERETIX_API_KEY") {
		t.Error("the package manager sees heretix-cli's credentials")
	}
	if !strings.Contains(res.Output, "DNF_VAR_token=repo") || !strings.Contains(res.Output, "NEEDRESTART_MODE=l") {
		t.Errorf("a variable it needs is missing:\n%s", res.Output)
	}
}

func TestTheLogHoldsEveryCommand(t *testing.T) {
	h := ubuntu()
	e := newEngine(t, h)
	if _, err := e.Run(t.Context(), planOf(debStep("openssl", []string{"openssl"}, "3.0.13-0ubuntu3.5", 1, "high"))); err != nil {
		t.Fatal(err)
	}
	_ = e.Log.Close()
	raw, err := os.ReadFile(e.Log.Path())
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"== refresh the package lists", `argv     ["apt-get" "update"]`, "== try openssl (nothing changes)", "== update openssl", "NEEDRESTART_MODE=l", "== verify", "openssl", "-> 3.0.13-0ubuntu3.5"} {
		if !strings.Contains(text, want) {
			t.Errorf("the log lacks %q:\n%s", want, text)
		}
	}
	if filepath.Ext(e.Log.Path()) != ".log" {
		t.Errorf("log path = %s", e.Log.Path())
	}
}

func slicesContain(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestRollbackIsCheckedBeforeAnythingChanges(t *testing.T) {
	h := ubuntu()
	// Ubuntu keeps only the newest update: the openssl installed now is gone, sudo's is still there.
	h.offered = map[string][]string{
		"libssl3t64": {"3.0.13-0ubuntu3", "3.0.13-0ubuntu3.5"},
		"openssl":    {"3.0.13-0ubuntu3", "3.0.13-0ubuntu3.5"},
		"sudo":       {"1.9.15p5-3ubuntu5", "1.9.15p5-3ubuntu5.24.04.1"},
	}
	e := newEngine(t, h)
	e.Apply = false
	out, err := e.Run(t.Context(), planOf(
		debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high"),
		debStep("sudo", []string{"sudo"}, "1.9.15p5-3ubuntu5.24.04.1", 0, "medium"),
	))
	if err != nil {
		t.Fatal(err)
	}
	// One read-only query for every package, after the lists are refreshed and before any trial.
	if !h.ran("apt-cache madison libssl3t64 openssl sudo") {
		t.Errorf("calls = %q", h.argvs())
	}
	ossl, sudo := out.Steps[0].Rollback, out.Steps[1].Rollback
	if ossl == nil || ossl.State != RollbackNotPossible || strings.Join(ossl.Missing, ",") != "libssl3t64 3.0.13-0ubuntu3.4,openssl 3.0.13-0ubuntu3.4" {
		t.Errorf("openssl rollback = %+v", ossl)
	}
	if sudo == nil || sudo.State != RollbackPossible || sudo.Missing != nil || sudo.Command != "" {
		t.Errorf("sudo rollback = %+v", sudo)
	}
}

func TestRollbackIsUnknownWhenTheRepositoriesCannotBeAsked(t *testing.T) {
	h := rhel()
	h.failAvail = true
	e := newEngine(t, h)
	out, err := e.Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil {
		t.Fatal(err)
	}
	// It does not stop the run: the update is still applied, and how to undo it still written down.
	s := out.Steps[0]
	if s.Status != "applied" || s.Rollback == nil || s.Rollback.State != RollbackUnknown || s.Rollback.Command != "dnf history undo 47" {
		t.Errorf("step = %+v rollback %+v", s, s.Rollback)
	}
}

func TestTheRollbackCommandIsWrittenDownNotRun(t *testing.T) {
	h := rhel()
	e := newEngine(t, h)
	out, err := e.Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil {
		t.Fatal(err)
	}
	if !h.ran("dnf -q repoquery --showduplicates") {
		t.Errorf("calls = %q", h.argvs())
	}
	if rb := out.Steps[0].Rollback; rb == nil || rb.State != RollbackPossible || rb.Command != "dnf history undo 47" {
		t.Errorf("rollback = %+v", rb)
	}
	if h.ran("dnf history undo") || h.ran("dnf downgrade") {
		t.Errorf("heretix-cli rolled back by itself: %q", h.argvs())
	}

	u := ubuntu()
	ue := newEngine(t, u)
	uo, err := ue.Run(t.Context(), planOf(debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 0, "high")))
	if err != nil {
		t.Fatal(err)
	}
	want := "apt-get install --allow-downgrades -o Dpkg::Options::=--force-confold libssl3t64=3.0.13-0ubuntu3.4 openssl=3.0.13-0ubuntu3.4"
	if rb := uo.Steps[0].Rollback; rb == nil || rb.Command != want {
		t.Errorf("rollback = %+v", rb)
	}
	if u.ran("apt-get install --allow-downgrades") {
		t.Error("heretix-cli rolled back by itself")
	}
}

func TestParseAvailableReadsBothManagers(t *testing.T) {
	apt := (&Host{Manager: ManagerAPT}).ParseAvailable("     libc6 | 2.39-0ubuntu8.13 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n" +
		"     libc6 | 2.39-0ubuntu8 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n" +
		"util-linux | 1:2.39.3-9ubuntu6.7 | http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\nN: odd line\n")
	if !apt["libc6"]["2.39-0ubuntu8"] || !apt["libc6"]["2.39-0ubuntu8.13"] || apt["libc6"]["2.39-0ubuntu8.12"] || !apt["util-linux"]["1:2.39.3-9ubuntu6.7"] || len(apt) != 2 {
		t.Errorf("apt = %v", apt)
	}
	dnf := (&Host{Manager: ManagerDNF}).ParseAvailable("glibc\t0:2.34-290.el9_9\nglibc\t0:2.34-290.el9_9.3\nopenssl-libs\t1:3.5.9-1.el9_9\n\n")
	if !dnf["glibc"]["0:2.34-290.el9_9"] || !dnf["openssl-libs"]["1:3.5.9-1.el9_9"] || len(dnf) != 2 {
		t.Errorf("dnf = %v", dnf)
	}
}

func TestAStepWhoseFixIsNotOfferedYetIsSkipped(t *testing.T) {
	h := rhel()
	// A rebuild (Rocky, Alma) a few days behind Red Hat: only the version installed is on offer.
	h.offered = map[string][]string{"openssl": {"1:3.2.2-6.el9_5"}, "openssl-libs": {"1:3.2.2-6.el9_5"}}
	e := newEngine(t, h)
	out, err := e.Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil {
		t.Fatal(err)
	}
	s := out.Steps[0]
	if s.Status != "skipped" || !strings.HasPrefix(s.Reason, NotOffered) || !strings.Contains(s.Reason, "openssl 1:3.2.2-6.el9_5") {
		t.Errorf("step = %+v", s)
	}
	if h.ran("dnf check-update") || h.ran("dnf upgrade") || out.ExitCode() != 0 {
		t.Errorf("calls %q, exit %d", h.argvs(), out.ExitCode())
	}

	// A newer version that is still below the fix is not enough either.
	h2 := rhel()
	h2.offered = map[string][]string{"openssl": {"1:3.2.2-6.el9_5", "1:3.2.2-6.el9_5.0.1"}, "openssl-libs": {"1:3.2.2-6.el9_5"}}
	out2, _ := newEngine(t, h2).Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if out2.Steps[0].Status != "skipped" {
		t.Errorf("step = %+v", out2.Steps[0])
	}

	// When the repositories cannot be asked, the step is tried as before.
	h3 := rhel()
	h3.failAvail = true
	out3, _ := newEngine(t, h3).Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if out3.Steps[0].Status != "applied" {
		t.Errorf("step = %+v", out3.Steps[0])
	}
}

func TestAnAptPackageNumberedApartFromItsSourceIsJudgedByANewerVersion(t *testing.T) {
	h := ubuntu()
	// gcc's binary is "4:13.2.0-7ubuntu1" while its source (gcc-defaults) is "1.214ubuntu1".
	h.installed = map[string]Installed{"gcc": {Version: "4:13.2.0-7ubuntu1", SourceVersion: "1.214ubuntu1"}}
	h.upgrades = map[string]Installed{"gcc": {Version: "4:13.2.0-7ubuntu1.1", SourceVersion: "1.214ubuntu1.1"}}
	h.offered = map[string][]string{"gcc": {"4:13.2.0-7ubuntu1", "4:13.2.0-7ubuntu1.1"}}
	out, err := newEngine(t, h).Run(t.Context(), planOf(debStep("gcc-defaults", []string{"gcc"}, "1.214ubuntu1.1", 0, "low")))
	if err != nil {
		t.Fatal(err)
	}
	if out.Steps[0].Status != "applied" || out.Steps[0].Result != ResultFixed {
		t.Errorf("step = %+v", out.Steps[0])
	}
}

func TestADnfStepThatMakesNoTransactionGetsNoUndo(t *testing.T) {
	h := rhel()
	h.installed["curl"] = Installed{Version: "0:7.76.1-31.el9", SourceVersion: "0:7.76.1-31.el9"}
	// curl's upgrade changes nothing (listed, but the mirror has not got it): no new transaction.
	h.offered = map[string][]string{
		"openssl": {"1:3.2.2-6.el9_5", "1:3.2.2-6.el9_5.1"}, "openssl-libs": {"1:3.2.2-6.el9_5", "1:3.2.2-6.el9_5.1"},
		"curl": {"0:7.76.1-31.el9", "0:7.76.1-31.el9_6.1"},
	}
	curl := management.Step{Key: "curl", SourcePackage: "curl", Manager: "dnf", Packages: []string{"curl"}}
	curl.Fix.Targets = append(curl.Fix.Targets, struct {
		From    string `json:"from"`
		Version string `json:"version"`
	}{Version: "0:7.76.1-31.el9_6.1"})
	out, err := newEngine(t, h).Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1"), curl))
	if err != nil {
		t.Fatal(err)
	}
	ossl, c := out.Steps[0], out.Steps[1]
	if ossl.Rollback == nil || ossl.Rollback.Command != "dnf history undo 47" {
		t.Errorf("openssl = %+v", ossl.Rollback)
	}
	// Not "dnf history undo 47": that would undo openssl's update.
	if c.Record != NoOwnTransaction || c.Rollback == nil || c.Rollback.Command != "" {
		t.Errorf("curl record %q rollback %+v", c.Record, c.Rollback)
	}
}
