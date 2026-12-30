package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
	"github.com/TITeee/heretix-cli/sbom"
	"github.com/TITeee/heretix-cli/schedule"
	"github.com/spf13/pflag"
)

type quietSystemd struct{ fail string }

func (q *quietSystemd) Run(_ context.Context, c remediate.Command) (remediate.Result, error) {
	if c.Argv[1] == q.fail {
		return remediate.Result{ExitCode: 1}, nil
	}
	return remediate.Result{Output: "ActiveState=active\n"}, nil
}

type reported struct {
	url, token, hostname string
	scheduled, plan      bool
}

// scheduleHost is a host with systemd; the reports it makes are kept, and answered with fail.
func scheduleHost(t *testing.T) (d scheduleDeps, systemd *quietSystemd, reports *[]reported, fail *error) {
	if runtime.GOOS == "windows" {
		t.Skip("a schedule is a systemd timer")
	}
	for _, k := range []string{schedule.EnvURL, schedule.EnvToken} {
		t.Setenv(k, "")
	}
	scheduleTime, scheduleApply, scheduleExclude, scheduleHostname, scheduleURL, scheduleToken = "02:00", "", nil, "web-01", "https://heretix.example.com", "hx_one"
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	systemd, reports, fail = &quietSystemd{}, &[]reported{}, new(error)
	return scheduleDeps{
		Host: &schedule.Host{Root: root, Runner: systemd}, Out: &bytes.Buffer{}, Root: true,
		Program: func() (string, error) { return "/usr/local/bin/heretix-cli", nil },
		Report: func(_ context.Context, c *management.Client, hostname string, sched *inventory.Schedule, plan bool) error {
			*reports = append(*reports, reported{c.BaseURL, c.Token, hostname, sched != nil, plan})
			return *fail
		},
	}, systemd, reports, fail
}

func TestScheduleOnChecksBeforeItSetsAnythingUp(t *testing.T) {
	d, _, reports, fail := scheduleHost(t)
	*fail = errors.New("403")
	if err := runScheduleOn(t.Context(), d); err == nil || !strings.Contains(err.Error(), "nothing was set up") || d.Host.Installed() {
		t.Fatalf("err = %v, installed %v", err, d.Host.Installed())
	}
	*fail, *reports = nil, nil
	if err := runScheduleOn(t.Context(), d); err != nil || !d.Host.Installed() {
		t.Fatalf("err = %v, installed %v", err, d.Host.Installed())
	}
	if len(*reports) != 1 || (*reports)[0] != (reported{"https://heretix.example.com", "hx_one", "web-01", true, false}) {
		t.Errorf("reports = %+v", *reports)
	}
	if out := d.Out.(*bytes.Buffer).String(); !strings.Contains(out, "Every night at 02:00") || strings.Contains(out, "hx_one") || strings.Contains(out, "apply the updates") {
		t.Errorf("output:\n%s", out)
	}
}

func TestScheduleOnNeedsRootAndSystemd(t *testing.T) {
	d, _, reports, _ := scheduleHost(t)
	d.Root = false
	if err := runScheduleOn(t.Context(), d); !errors.Is(err, errNotRoot) {
		t.Errorf("not root: %v", err)
	}
	d.Root = true
	d.Host.Root = t.TempDir()
	if err := runScheduleOn(t.Context(), d); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Errorf("no systemd: %v", err)
	}
	d.Program = func() (string, error) { return "", errors.New("can be changed by users other than root") }
	if err := runScheduleOn(t.Context(), d); err == nil || !strings.Contains(err.Error(), "other than root") {
		t.Errorf("an untrusted program: %v", err)
	}
	if len(*reports) != 0 {
		t.Errorf("reports = %+v", *reports)
	}
}

func TestTheStoredTokenGoesOnlyToItsOwnServer(t *testing.T) {
	d, _, reports, _ := scheduleHost(t)
	if err := runScheduleOn(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	// Another time only: neither is given again.
	scheduleURL, scheduleToken, scheduleTime = "", "", "04:00"
	if err := runScheduleOn(t.Context(), d); err != nil || (*reports)[1].token != "hx_one" {
		t.Fatalf("err = %v, reports = %+v", err, *reports)
	}
	scheduleURL = "https://other.example.com"
	if err := runScheduleOn(t.Context(), d); err == nil || !strings.Contains(err.Error(), "no access token") || len(*reports) != 2 {
		t.Errorf("err = %v, reports = %+v", err, *reports)
	}
}

func TestAScheduleThatCouldNotBeStartedIsTakenBack(t *testing.T) {
	d, systemd, reports, _ := scheduleHost(t)
	systemd.fail = "enable"
	if err := runScheduleOn(t.Context(), d); err == nil || d.Host.Installed() {
		t.Fatalf("err = %v, installed %v", err, d.Host.Installed())
	}
	if n := len(*reports); n != 2 || (*reports)[n-1].scheduled {
		t.Errorf("heretix-management still takes the host for a scheduled one: %+v", *reports)
	}
}

func TestScheduleOffTellsHeretixManagementAndDoesNotNeedIt(t *testing.T) {
	d, _, reports, fail := scheduleHost(t)
	if err := runScheduleOn(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	*fail = errors.New("cannot be reached")
	defer func(w io.Writer) { stderr = w }(stderr)
	var warned bytes.Buffer
	stderr = &warned
	if err := runScheduleOff(t.Context(), d); err != nil || d.Host.Installed() {
		t.Fatalf("err = %v, installed %v", err, d.Host.Installed())
	}
	if last := (*reports)[len(*reports)-1]; last.scheduled || last.token != "hx_one" {
		t.Errorf("last report = %+v", last)
	}
	if !strings.Contains(warned.String(), "still takes this host for a scheduled one") {
		t.Errorf("warning = %q", warned.String())
	}
}

func TestTheSBOMSaysThatTheHostIsScheduled(t *testing.T) {
	inv := inventory.New("web-01", inventory.OSInfo{})
	if p := sbom.GenerateCycloneDX(inv, sbom.Generator{Name: "heretix-cli"}).Metadata.Properties; p != nil {
		t.Errorf("not scheduled: %+v", *p)
	}
	inv.Schedule = &inventory.Schedule{}
	p := sbom.GenerateCycloneDX(inv, sbom.Generator{Name: "heretix-cli"}).Metadata.Properties
	if p == nil || len(*p) != 1 || (*p)[0].Name != "heretix:scheduled" || (*p)[0].Value != "true" {
		t.Errorf("scheduled: %+v", p)
	}
	inv.Schedule.ApplyKEV = true
	p = sbom.GenerateCycloneDX(inv, sbom.Generator{Name: "heretix-cli"}).Metadata.Properties
	if p == nil || len(*p) != 2 || (*p)[1].Name != "heretix:scheduled-apply" || (*p)[1].Value != "kev" {
		t.Errorf("scheduled with updates: %+v", p)
	}
}

// typed parses the flags of a "schedule on" as a user would type them.
func typed(t *testing.T, args ...string) *pflag.FlagSet {
	t.Helper()
	f := pflag.NewFlagSet("on", pflag.ContinueOnError)
	for _, name := range []string{"time", "apply", "hostname", "url", "token"} {
		f.String(name, "", "")
	}
	f.StringSlice("exclude", nil, "")
	if err := f.Parse(args); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestTheRefusalOfAProgramSaysWhatToTypeInstead(t *testing.T) {
	refused := &schedule.UntrustedError{Program: "/tmp/heretix-cli", Path: "/tmp/heretix-cli"}
	got := installHint(refused, typed(t, "--apply", "kev", "--exclude", "linux,glibc")).Error()
	want := `/tmp/heretix-cli can be changed by users other than root, and root would run /tmp/heretix-cli every night.
Install it where only root can change it, and run it from there:
  sudo install -m 0755 /tmp/heretix-cli /usr/local/bin/heretix-cli
  sudo -E /usr/local/bin/heretix-cli schedule on --apply kev --exclude linux,glibc`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	other := errors.New("no such file")
	if err := installHint(other, typed(t)); err != other {
		t.Errorf("another error: %v", err)
	}
}

func TestTheRefusalNeverShowsASecret(t *testing.T) {
	refused := &schedule.UntrustedError{Program: "/tmp/heretix-cli", Path: "/tmp"}
	got := installHint(refused, typed(t, "--token", "hx_secret", "--url", "https://me:hunter2@heretix.example.com")).Error()
	if strings.Contains(got, "hx_secret") || strings.Contains(got, "hunter2") || !strings.HasSuffix(got, "schedule on --token ... --url ...") {
		t.Errorf("got:\n%s", got)
	}
}

func TestTheRefusalQuotesWhatAShellWouldRead(t *testing.T) {
	refused := &schedule.UntrustedError{Program: "/tmp/a b;reboot/heretix-cli", Path: "/tmp"}
	got := installHint(refused, typed(t, "--hostname", "it's $(id)")).Error()
	for _, want := range []string{`install -m 0755 '/tmp/a b;reboot/heretix-cli' /usr/local/bin/heretix-cli`, `--hostname 'it'\''s $(id)'`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is not in:\n%s", want, got)
		}
	}
}

// Installing it again would change nothing.
func TestARefusedInstalledProgramPointsAtTheDirectory(t *testing.T) {
	refused := &schedule.UntrustedError{Program: schedule.InstallPath, Path: "/usr/local"}
	got := installHint(refused, typed(t)).Error()
	if !strings.Contains(got, "ls -ld /usr/local") || strings.Contains(got, "sudo install") {
		t.Errorf("got:\n%s", got)
	}
}
