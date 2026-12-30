package schedule

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/remediate"
)

// fakeSystemd records what systemctl is asked, and fails the verbs in fail.
type fakeSystemd struct {
	calls []string
	fail  string
	show  map[string]string
}

func (f *fakeSystemd) Run(_ context.Context, c remediate.Command) (remediate.Result, error) {
	f.calls = append(f.calls, strings.Join(c.Argv, " "))
	if f.fail != "" && c.Argv[1] == f.fail {
		return remediate.Result{ExitCode: 1, Output: "Failed to " + f.fail}, nil
	}
	if c.Argv[1] == "show" {
		return remediate.Result{Output: f.show[c.Argv[2]]}, nil
	}
	return remediate.Result{}, nil
}

func newHost(t *testing.T) (*Host, *fakeSystemd) {
	if runtime.GOOS == "windows" {
		t.Skip("a schedule is a systemd timer")
	}
	f := &fakeSystemd{}
	return &Host{Root: t.TempDir(), Runner: f}, f
}

func read(t *testing.T, h *Host, path string) string {
	t.Helper()
	b, err := os.ReadFile(h.path(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var nightly = Config{Time: "02:00", Program: "/usr/local/bin/heretix-cli"}
var testEnv = map[string]string{EnvURL: "https://heretix.example.com", EnvToken: "hx_secret"}

func TestInstallWritesOrdinaryCommandsAndAPrivateToken(t *testing.T) {
	h, sd := newHost(t)
	if err := h.Install(t.Context(), nightly, testEnv); err != nil {
		t.Fatal(err)
	}
	service, timer := read(t, h, servicePath), read(t, h, timerPath)
	if strings.Contains(service, "remediate") || h.AppliesKEV() {
		t.Errorf("a run that was not asked to apply updates does:\n%s", service)
	}
	for _, want := range []string{"ExecStart=/usr/local/bin/heretix-cli collect --output /run/heretix-cli-schedule/sbom.json\nExecStart=/usr/local/bin/heretix-cli upload /run/heretix-cli-schedule/sbom.json\n", "KillMode=mixed"} {
		if !strings.Contains(service, want) {
			t.Errorf("the service lacks %q:\n%s", want, service)
		}
	}
	if !strings.Contains(timer, "OnCalendar=*-*-* 02:00:00\nRandomizedDelaySec=1800\n") || strings.Contains(timer, "Persistent") {
		t.Errorf("timer:\n%s", timer)
	}
	if strings.Contains(service+timer, "hx_secret") {
		t.Error("the token is in a file everybody may read")
	}
	info, err := os.Stat(h.path(envPath))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("environment file: %v, %v", info.Mode(), err)
	}
	if url, token := h.StoredCredentials(); url != testEnv[EnvURL] || token != "hx_secret" {
		t.Errorf("stored = %q, %q", url, token)
	}
	want := []string{"systemctl daemon-reload", "systemctl enable heretix-cli-schedule.timer", "systemctl restart heretix-cli-schedule.timer"}
	if !slices.Equal(sd.calls, want) {
		t.Errorf("calls = %q", sd.calls)
	}

	c := nightly
	c.ApplyKEV, c.Exclude, c.Hostname = true, []string{"linux", "g++"}, "web-01"
	if err := h.Install(t.Context(), c, testEnv); err != nil {
		t.Fatal(err)
	}
	if s := read(t, h, servicePath); strings.Count(s, "ExecStart=") != 1 || !strings.Contains(s, "ExecStart=/usr/local/bin/heretix-cli remediate --apply --yes --only kev --timeout 2h --hostname web-01 --exclude linux --exclude g++\n") {
		t.Errorf("service:\n%s", s)
	}
	if !h.AppliesKEV() {
		t.Error("AppliesKEV is false")
	}
	if h.StoredHostname() != "web-01" {
		t.Errorf("hostname = %q", h.StoredHostname())
	}
}

// What reaches the unit file is run by root: nothing given may add a line, an argument or a
// specifier to it.
func TestValuesThatWouldChangeTheUnitAreRefused(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"time, new line":      func(c *Config) { c.Time = "02:00\nOnBootSec=1" },
		"time, trailing line": func(c *Config) { c.Time = "02:00\n" },
		"time, other form":    func(c *Config) { c.Time = "2:00" },
		"time, out of range":  func(c *Config) { c.Time = "24:00" },
		"time, empty":         func(c *Config) { c.Time = "" },
		"exclude, command":    func(c *Config) { c.Exclude = []string{"x\nExecStart=/bin/sh"} },
		"exclude, argument":   func(c *Config) { c.Exclude = []string{"x --min-severity"} },
		"exclude, flag":       func(c *Config) { c.Exclude = []string{"--url"} },
		"exclude, specifier":  func(c *Config) { c.Exclude = []string{"%h"} },
		"hostname, new line":  func(c *Config) { c.Hostname = "web\nExecStart=/bin/sh" },
		"hostname, flag":      func(c *Config) { c.Hostname = "--url=http://evil" },
		"hostname, variable":  func(c *Config) { c.Hostname = "$HERETIX_MANAGEMENT_TOKEN" },
		"program, spaces":     func(c *Config) { c.Program = "/opt/my tools/heretix-cli" },
		"program, relative":   func(c *Config) { c.Program = "heretix-cli" },
		"exclude, no apply":   func(c *Config) { c.ApplyKEV, c.Exclude = false, []string{"linux"} },
	} {
		h, sd := newHost(t)
		c := nightly
		c.ApplyKEV = true
		change(&c)
		if err := h.Install(t.Context(), c, testEnv); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if h.Installed() || len(sd.calls) > 0 {
			t.Errorf("%s: something was set up", name)
		}
	}
}

func TestEnvironmentKeepsTheProxyAndRefusesASecondLine(t *testing.T) {
	none := func(string) string { return "" }
	env, err := Environment("https://h.example.com", "hx_a", func(k string) string {
		return map[string]string{"HTTPS_PROXY": "http://proxy:3128", "LD_PRELOAD": "/tmp/x.so"}[k]
	})
	if err != nil || env["HTTPS_PROXY"] != "http://proxy:3128" || len(env) != 3 {
		t.Errorf("env = %v, err = %v", env, err)
	}
	for _, token := range []string{"hx_a\nLD_PRELOAD=/tmp/x.so", `hx_"a`, `hx\a`, " hx_a", ""} {
		if _, err := Environment("https://h.example.com", token, none); err == nil {
			t.Errorf("token %q accepted", token)
		}
	}
}

func TestAFailedInstallLeavesTheHostAsItWas(t *testing.T) {
	h, sd := newHost(t)
	sd.fail = "enable"
	if err := h.Install(t.Context(), nightly, testEnv); err == nil {
		t.Fatal("no error")
	}
	for _, p := range []string{envPath, servicePath, timerPath, filepath.Dir(envPath)} {
		if _, err := os.Lstat(h.path(p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left behind", p)
		}
	}

	sd.fail = ""
	if err := h.Install(t.Context(), nightly, testEnv); err != nil {
		t.Fatal(err)
	}
	service, timer, env := read(t, h, servicePath), read(t, h, timerPath), read(t, h, envPath)
	sd.fail = "enable"
	c := nightly
	c.Time, c.ApplyKEV = "04:00", true
	if err := h.Install(t.Context(), c, map[string]string{EnvURL: "https://other.example.com", EnvToken: "hx_other"}); err == nil {
		t.Fatal("no error")
	}
	if read(t, h, servicePath) != service || read(t, h, timerPath) != timer || read(t, h, envPath) != env {
		t.Error("the earlier schedule was changed")
	}
}

func TestRemoveTakesTheTokenAway(t *testing.T) {
	h, sd := newHost(t)
	if err := h.Install(t.Context(), nightly, testEnv); err != nil {
		t.Fatal(err)
	}
	if err := h.Remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.path(envPath)); !errors.Is(err, os.ErrNotExist) || h.Installed() {
		t.Error("the schedule is still there")
	}
	if !slices.Contains(sd.calls, "systemctl disable --now heretix-cli-schedule.timer") {
		t.Errorf("calls = %q", sd.calls)
	}
}

func TestStatus(t *testing.T) {
	h, sd := newHost(t)
	c := nightly
	c.Time, c.ApplyKEV, c.Exclude = "03:30", true, []string{"linux"}
	if err := h.Install(t.Context(), c, testEnv); err != nil {
		t.Fatal(err)
	}
	sd.show = map[string]string{
		Unit + ".timer":   "ActiveState=active\nNextElapseUSecRealtime=Thu 2026-12-31 03:41:07 JST\n",
		Unit + ".service": "ActiveState=failed\nResult=exit-code\nExecMainStatus=2\nInactiveEnterTimestamp=Wed 2026-12-30 03:35:00 JST\n",
	}
	s, err := h.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if s.Time != "03:30" || !s.ApplyKEV || !slices.Equal(s.Exclude, []string{"linux"}) || !s.Active || s.Next != "Thu 2026-12-31 03:41:07 JST" || s.LastOK || s.LastExit != "2" || s.LastEnd == "" {
		t.Errorf("status = %+v", s)
	}
}
