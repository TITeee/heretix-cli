package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
)

// A heretix-management that serves a plan, and a different one after the update (the count falls).
func planServer(t *testing.T, before, after int, uploads *int32) *management.Client {
	t.Helper()
	var plans atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer hx_secret" {
			http.Error(w, `{"error":"no"}`, 401)
			return
		}
		if r.URL.Path != "/api/remediation/plan" {
			http.NotFound(w, r)
			return
		}
		n := before
		if uploads != nil && atomic.LoadInt32(uploads) > 0 && plans.Add(1) > 0 && atomic.LoadInt32(uploads) > 1 {
			n = after
		}
		fix := "3.0.13-0ubuntu3.5"
		body := map[string]any{
			"schema": 1, "asset": map[string]any{"id": "a1", "hostname": "web-01", "osName": "Ubuntu 24.04"},
			"generatedAt": "2026-12-17T02:15:10Z", "alertCount": n, "kevCount": n / 10,
			"steps": []any{map[string]any{
				"key": "openssl", "sourcePackage": "openssl", "manager": "apt", "packages": []string{"libssl3t64", "openssl"},
				"fix": map[string]any{"debSourceVersion": fix, "targets": []any{}}, "findings": map[string]any{"total": 8, "kev": 1, "maxSeverity": "high"},
				"reboot": false, "restart": map[string]any{"known": true, "services": []string{"nginx.service"}, "processes": []string{"bash"}}, "checks": []any{},
			}},
			"notApplied": map[string]any{"dependencies": 2, "products": 0, "noFix": 1, "osUpdatesWithoutPackages": 0},
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return &management.Client{HTTP: srv.Client(), BaseURL: srv.URL, Token: "hx_secret", UserAgent: "test"}
}

// An Ubuntu host that has the vulnerable openssl, whose runner records every command.
type ubuntuRunner struct {
	version string
	calls   []string
}

func (u *ubuntuRunner) Run(_ context.Context, c remediate.Command) (remediate.Result, error) {
	line := strings.Join(c.Argv, " ")
	u.calls = append(u.calls, line)
	switch {
	case c.Argv[0] == "dpkg-query":
		return remediate.Result{Output: "libssl3t64\tii \t" + u.version + "\t" + u.version + "\nopenssl\tii \t" + u.version + "\t" + u.version + "\n"}, nil
	case strings.Contains(line, "-y"):
		u.version = "3.0.13-0ubuntu3.5"
		return remediate.Result{Output: "Setting up openssl\n", Duration: time.Second}, nil
	}
	return remediate.Result{Duration: time.Second}, nil
}

func newDeps(t *testing.T, client *management.Client, runner remediate.Runner, uploads *int32) (remediateDeps, *bytes.Buffer) {
	var out bytes.Buffer
	return remediateDeps{
		Client: client, Runner: runner, Manager: remediate.ManagerAPT, Stdout: &out, Secrets: []string{"hx_secret"},
		Refresh: func(context.Context) (*management.ScanResult, error) {
			atomic.AddInt32(uploads, 1)
			return &management.ScanResult{NewAlerts: 0, ResolvedAlerts: 3}, nil
		},
	}, &out
}

func baseConfig(t *testing.T) remediateConfig {
	return remediateConfig{Hostname: "web-01", LogDir: t.TempDir(), KeepLogs: 30, CLIVer: "0.13.0"}
}

func TestRemediationAppliesAndReportsTheCounts(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	host := &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}
	deps, out := newDeps(t, client, host, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true

	code, err := runRemediation(t.Context(), cfg, deps)
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v\n%s", code, err, out.String())
	}
	if uploads != 2 {
		t.Errorf("uploads = %d: the host is told before the plan and again after the update", uploads)
	}
	report := out.String()
	for _, want := range []string{"Plan for web-01 (Ubuntu 24.04)", "openssl", "(1 KEV)", "fixed", "Open findings: 148 -> 137", "Restart (not done by heretix-cli): nginx.service", "bash", "Log: "} {
		if !strings.Contains(report, want) {
			t.Errorf("the report lacks %q:\n%s", want, report)
		}
	}
	if !strings.Contains(strings.Join(host.calls, "\n"), "apt-get install --only-upgrade -y -o Dpkg::Options::=--force-confold libssl3t64 openssl") {
		t.Errorf("calls = %q", host.calls)
	}
	// The log is a file of its own, private, and the token is not in it.
	logs, _ := filepath.Glob(filepath.Join(cfg.LogDir, "remediate-*.log"))
	if len(logs) != 1 {
		t.Fatalf("logs = %v", logs)
	}
	raw, _ := os.ReadFile(logs[0])
	if strings.Contains(string(raw), "hx_secret") || !strings.Contains(string(raw), "result: all-fixed  exit 0") {
		t.Errorf("log:\n%s", raw)
	}
	info, _ := os.Stat(logs[0])
	if info.Mode().Perm() != 0o600 {
		t.Errorf("log mode = %v", info.Mode().Perm())
	}
}

func TestRemediationChecksByDefaultAndChangesNothing(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	host := &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}
	deps, out := newDeps(t, client, host, &uploads)
	code, err := runRemediation(t.Context(), baseConfig(t), deps)
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v", code, err)
	}
	for _, c := range host.calls {
		if strings.Contains(c, " -y") {
			t.Errorf("a check run upgraded something: %s", c)
		}
	}
	if uploads != 1 || !strings.Contains(out.String(), "Check only: 1 update(s) would be applied. Run again with --apply") {
		t.Errorf("uploads = %d\n%s", uploads, out.String())
	}
}

func TestRemediationAsksOnceAndStopsWhenTheAnswerIsNo(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	host := &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}
	deps, out := newDeps(t, client, host, &uploads)
	asked := 0
	deps.Ask = func(n int) bool { asked++; return false }
	cfg := baseConfig(t)
	cfg.Apply = true
	code, err := runRemediation(t.Context(), cfg, deps)
	if err != nil || code != 0 || asked != 1 || host.version != "3.0.13-0ubuntu3.4" || !strings.Contains(out.String(), "Nothing was changed: not confirmed.") {
		t.Errorf("code %d err %v asked %d version %s\n%s", code, err, asked, host.version, out.String())
	}
	if uploads != 1 {
		t.Errorf("uploads = %d: nothing changed, so nothing to tell", uploads)
	}
	// With no way to ask (no terminal) and no --yes, nothing is applied either.
	deps2, _ := newDeps(t, planServer(t, 1, 1, &uploads), &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	deps2.Ask = nil
	cfg2 := baseConfig(t)
	cfg2.Apply = true
	if _, err := runRemediation(t.Context(), cfg2, deps2); err != nil {
		t.Fatal(err)
	}
}

func TestRemediationExitCodeIsOneWhenAnUpdateIsNotFixed(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 148, &uploads)
	host := &stuckRunner{ubuntuRunner{version: "3.0.13-0ubuntu3.4"}}
	deps, out := newDeps(t, client, host, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	code, err := runRemediation(t.Context(), cfg, deps)
	if err != nil || code != 1 || !strings.Contains(out.String(), "NOT FIXED") {
		t.Errorf("code %d err %v\n%s", code, err, out.String())
	}
}

// stuckRunner installs a version that is still below the fix: the repository is behind.
type stuckRunner struct{ ubuntuRunner }

func (s *stuckRunner) Run(ctx context.Context, c remediate.Command) (remediate.Result, error) {
	res, err := s.ubuntuRunner.Run(ctx, c)
	if strings.Contains(strings.Join(c.Argv, " "), "-y") {
		s.version = "3.0.13-0ubuntu3.4+esm1"
	}
	return res, err
}

func TestRemediationJSONHasTheAgreedShape(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	deps, _ := newDeps(t, client, &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes, cfg.JSON = true, true, true
	cfg.Filter = remediate.Filter{OnlyKEV: true}

	// The JSON goes to standard output: capture it.
	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	code, err := runRemediation(t.Context(), cfg, deps)
	w.Close()
	os.Stdout = orig
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	var res map[string]any
	if err := json.NewDecoder(r).Decode(&res); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"run", "cliVersion", "host", "asset", "startedAt", "finishedAt", "mode", "options", "planGeneratedAt", "steps", "commands", "alerts", "restart", "reboot", "result", "exitCode", "log"} {
		if _, ok := res[key]; !ok {
			t.Errorf("the JSON lacks %q: %v", key, res)
		}
	}
	if res["mode"] != "apply" || res["result"] != "all-fixed" || res["exitCode"].(float64) != 0 {
		t.Errorf("result = %v %v %v", res["mode"], res["result"], res["exitCode"])
	}
	alerts := res["alerts"].(map[string]any)
	if alerts["before"].(map[string]any)["open"].(float64) != 148 || alerts["after"].(map[string]any)["open"].(float64) != 137 {
		t.Errorf("alerts = %v", alerts)
	}
	if res["options"].(map[string]any)["onlyKev"] != true {
		t.Errorf("options = %v", res["options"])
	}
}

func TestRemediationExplainsARefusedPlan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"error":"API token lacks the required scope: remediate"}`))
	}))
	defer srv.Close()
	var uploads int32
	deps, _ := newDeps(t, &management.Client{HTTP: srv.Client(), BaseURL: srv.URL, Token: "hx_secret"}, &ubuntuRunner{}, &uploads)
	cfg := baseConfig(t)
	cfg.NoRefresh = true
	code, err := runRemediation(t.Context(), cfg, deps)
	if code != 2 || err == nil || !strings.Contains(err.Error(), "lacks the required scope: remediate") || !strings.Contains(err.Error(), "needs the remediate scope") {
		t.Errorf("code %d err %v", code, err)
	}
	// The failure is in the log too.
	logs, _ := filepath.Glob(filepath.Join(cfg.LogDir, "remediate-*.log"))
	raw, _ := os.ReadFile(logs[0])
	if !strings.Contains(string(raw), "== stopped") {
		t.Errorf("log:\n%s", raw)
	}
}

func TestRemediationNoLogKeepsNoFile(t *testing.T) {
	var uploads int32
	client := planServer(t, 1, 1, &uploads)
	deps, _ := newDeps(t, client, &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	cfg := baseConfig(t)
	cfg.NoLog, cfg.NoRefresh = true, true
	if _, err := runRemediation(t.Context(), cfg, deps); err != nil {
		t.Fatal(err)
	}
	if logs, _ := filepath.Glob(filepath.Join(cfg.LogDir, "*")); len(logs) != 0 {
		t.Errorf("logs = %v", logs)
	}
	if uploads != 0 {
		t.Errorf("uploads = %d, --no-refresh uploads nothing before the plan", uploads)
	}
}
