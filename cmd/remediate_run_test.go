package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
)

// The run reports each test's heretix-management received, and the tests whose reports it refuses.
var (
	runReportsMu sync.Mutex
	runReports   = map[string][]map[string]any{}
	refuseRuns   = map[string]bool{}
	// takesChecks are the tests whose heretix-management takes the report of a check-only run.
	takesChecks = map[string]bool{}
)

func takeChecks(t *testing.T) {
	runReportsMu.Lock()
	defer runReportsMu.Unlock()
	takesChecks[t.Name()] = true
}

func reportsOf(t *testing.T) []map[string]any {
	runReportsMu.Lock()
	defer runReportsMu.Unlock()
	return runReports[t.Name()]
}

// A heretix-management that serves a plan, and a different one after the update (the count falls).
func planServer(t *testing.T, before, after int, uploads *int32) *management.Client {
	t.Helper()
	var plans atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer hx_secret" {
			http.Error(w, `{"error":"no"}`, 401)
			return
		}
		if r.URL.Path == "/api/remediation/runs" && r.Method == http.MethodPost {
			var rep map[string]any
			_ = json.NewDecoder(r.Body).Decode(&rep)
			runReportsMu.Lock()
			refuse := refuseRuns[t.Name()]
			if !refuse {
				runReports[t.Name()] = append(runReports[t.Name()], rep)
			}
			runReportsMu.Unlock()
			if refuse {
				http.Error(w, `{"error":"Forbidden"}`, 403)
				return
			}
			w.WriteHeader(201)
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
				// The step key is heretix-management's grouping key, NUL and all.
				"key": "os_update\u0000openssl", "sourcePackage": "openssl", "manager": "apt", "packages": []string{"libssl3t64", "openssl"},
				"fix": map[string]any{"debSourceVersion": fix, "targets": []any{}}, "findings": map[string]any{"total": 8, "kev": 1, "maxSeverity": "high"},
				"reboot": false, "restart": map[string]any{"known": true, "services": []string{"nginx.service"}, "processes": []string{"bash"}}, "checks": []any{},
			}},
			"notApplied": map[string]any{"dependencies": 2, "products": 0, "noFix": 1, "osUpdatesWithoutPackages": 0},
		}
		runReportsMu.Lock()
		if takesChecks[t.Name()] {
			body["takesChecks"] = true
			body["steps"].([]any)[0].(map[string]any)["fix"].(map[string]any)["targets"] = []any{map[string]any{"from": "3.0.13-0ubuntu3.4", "version": fix}}
		}
		runReportsMu.Unlock()
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return &management.Client{HTTP: srv.Client(), BaseURL: srv.URL, Token: "hx_secret", UserAgent: "test"}
}

// An Ubuntu host that has the vulnerable openssl, whose runner records every command.
type ubuntuRunner struct {
	version string
	calls   []string
	// keepsOld makes the repositories still offer the version installed before the update.
	keepsOld bool
}

func (u *ubuntuRunner) Run(_ context.Context, c remediate.Command) (remediate.Result, error) {
	line := strings.Join(c.Argv, " ")
	u.calls = append(u.calls, line)
	switch {
	case c.Argv[0] == "apt-cache" && u.keepsOld:
		return remediate.Result{Output: "libssl3t64 | 3.0.13-0ubuntu3.4 | noble-updates\nlibssl3t64 | 3.0.13-0ubuntu3.5 | noble-updates\nopenssl | 3.0.13-0ubuntu3.4 | noble-updates\nopenssl | 3.0.13-0ubuntu3.5 | noble-updates\n"}, nil
	case c.Argv[0] == "apt-cache":
		// As Ubuntu's archive: the release's first version and the newest update, not the one installed.
		return remediate.Result{Output: "libssl3t64 | 3.0.13-0ubuntu3 | noble\nlibssl3t64 | 3.0.13-0ubuntu3.5 | noble-updates\nopenssl | 3.0.13-0ubuntu3 | noble\nopenssl | 3.0.13-0ubuntu3.5 | noble-updates\n"}, nil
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
		OldCode: func() ([]string, []string, error) { return []string{"nginx.service"}, []string{"bash"}, nil },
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
	for _, want := range []string{"Plan for web-01 (Ubuntu 24.04)", "openssl", "(1 KEV)", "fixed", "Open findings: 148 -> 137",
		"trying 1 update(s) (this changes nothing)", "\n[1/1] openssl 3.0.13-0ubuntu3.4 -> ", "\n[1/1] openssl done (", "Restart (not done by heretix-cli): nginx.service", "bash", "Log: ",
		"No package manager rollback (the old version is no longer in the repositories; restore from a snapshot or backup):",
		"libssl3t64 3.0.13-0ubuntu3.4, openssl 3.0.13-0ubuntu3.4"} {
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
	// Windows has no Unix file modes, and remediate runs on Linux only.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("log mode = %v", info.Mode().Perm())
	}
	if !strings.Contains(string(raw), "recorded in heretix-management's audit log") {
		t.Errorf("the log does not say the run was recorded:\n%s", raw)
	}

	// heretix-management got a summary of the run: no command, no output, no log path.
	reps := reportsOf(t)
	if len(reps) != 1 {
		t.Fatalf("reports = %v", reps)
	}
	rep := reps[0]
	if rep["schema"] != float64(1) || rep["hostname"] != "web-01" || rep["result"] != "all-fixed" || rep["cliVersion"] != "0.13.0" {
		t.Errorf("report = %v", rep)
	}
	steps := rep["steps"].([]any)
	if len(steps) != 1 || steps[0].(map[string]any)["sourcePackage"] != "openssl" || steps[0].(map[string]any)["result"] != "fixed" {
		t.Errorf("steps = %v", steps)
	}
	if after := rep["alerts"].(map[string]any)["after"].(map[string]any); after["open"] != float64(137) {
		t.Errorf("alerts = %v", rep["alerts"])
	}
	for _, k := range []string{"commands", "log", "packages", "options"} {
		if _, ok := rep[k]; ok {
			t.Errorf("the report carries %q", k)
		}
	}
	if b, _ := json.Marshal(rep); strings.Contains(string(b), "apt-get") || strings.Contains(string(b), "Setting up") {
		t.Errorf("the report carries a command or its output: %s", b)
	}
}

func TestRemediationKeepsItsExitCodeWhenTheReportIsRefused(t *testing.T) {
	runReportsMu.Lock()
	refuseRuns[t.Name()] = true
	runReportsMu.Unlock()
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	deps, out := newDeps(t, client, &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes, cfg.JSON = true, true, false
	code, err := runRemediation(t.Context(), cfg, deps)
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v: a report heretix-management refused must not fail a run that fixed everything", code, err)
	}
	if !strings.Contains(out.String(), "Warning: could not record the run in heretix-management: HTTP 403") || !strings.Contains(out.String(), "remediate scope") {
		t.Errorf("report:\n%s", out.String())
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
	// Whether it can be undone is said before anything is applied.
	if !strings.Contains(out.String(), "Cannot be rolled back by the package manager (the version installed now is no longer in the repositories): openssl") ||
		!strings.Contains(out.String(), "Take a snapshot or backup first") {
		t.Errorf("report:\n%s", out.String())
	}
	if reps := reportsOf(t); len(reps) != 0 {
		t.Errorf("a check run was reported: %v", reps)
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
	if !strings.Contains(out.String(), "Cannot be rolled back by the package manager") {
		t.Errorf("the rollback state was not shown before asking:\n%s", out.String())
	}
	if err != nil || code != 0 || asked != 1 || host.version != "3.0.13-0ubuntu3.4" || !strings.Contains(out.String(), "Nothing was changed: not confirmed.") {
		t.Errorf("code %d err %v asked %d version %s\n%s", code, err, asked, host.version, out.String())
	}
	if uploads != 1 || len(reportsOf(t)) != 0 {
		t.Errorf("uploads = %d, reports = %v: nothing changed, so nothing to tell", uploads, reportsOf(t))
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
	for _, s := range res["steps"].([]any) {
		step := s.(map[string]any)
		if _, ok := step["key"]; ok || step["sourcePackage"] != "openssl" {
			t.Errorf("a step is named by its source package, without the plan's key: %v", step)
		}
		rb, _ := step["rollback"].(map[string]any)
		if rb["state"] != "not-possible" || len(rb["missing"].([]any)) != 2 {
			t.Errorf("rollback = %v", step["rollback"])
		}
	}
	if res["options"].(map[string]any)["onlyKev"] != true {
		t.Errorf("options = %v", res["options"])
	}
	if res["reported"] != true {
		t.Errorf("reported = %v", res["reported"])
	}
	if _, ok := res["reportError"]; ok {
		t.Errorf("reportError = %v on a run that was recorded", res["reportError"])
	}
}

// runJSON runs remediation with --json and returns the JSON it printed.
func runJSON(t *testing.T, cfg remediateConfig, deps remediateDeps) (int, map[string]any) {
	t.Helper()
	cfg.JSON = true
	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	code, err := runRemediation(t.Context(), cfg, deps)
	w.Close()
	os.Stdout = orig
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]any
	if err := json.NewDecoder(r).Decode(&res); err != nil {
		t.Fatal(err)
	}
	return code, res
}

func TestRemediationJSONSaysWhyTheRunWasNotRecorded(t *testing.T) {
	runReportsMu.Lock()
	refuseRuns[t.Name()] = true
	runReportsMu.Unlock()
	var uploads int32
	deps, _ := newDeps(t, planServer(t, 148, 137, &uploads), &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	code, res := runJSON(t, cfg, deps)
	if code != 0 || res["reported"] != false {
		t.Fatalf("code %d reported %v", code, res["reported"])
	}
	if msg, _ := res["reportError"].(string); !strings.Contains(msg, "HTTP 403") {
		t.Errorf("reportError = %q", msg)
	}
}

func TestRemediationReportsANotFixedRunAsSuch(t *testing.T) {
	var uploads int32
	deps, _ := newDeps(t, planServer(t, 148, 148, &uploads), &stuckRunner{ubuntuRunner{version: "3.0.13-0ubuntu3.4"}}, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	if code, err := runRemediation(t.Context(), cfg, deps); err != nil || code != 1 {
		t.Fatalf("code %d err %v", code, err)
	}
	reps := reportsOf(t)
	if len(reps) != 1 {
		t.Fatalf("reports = %v", reps)
	}
	step := reps[0]["steps"].([]any)[0].(map[string]any)
	if reps[0]["result"] != "not-all-fixed" || reps[0]["exitCode"] != float64(1) || step["status"] != "applied" || step["result"] != "not-fixed" {
		t.Errorf("report = %v", reps[0])
	}
}

func TestRemediationReportsEvenWhenTheUploadAfterTheUpdateFails(t *testing.T) {
	var uploads int32
	deps, out := newDeps(t, planServer(t, 148, 137, &uploads), &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	deps.Refresh = func(context.Context) (*management.ScanResult, error) {
		if atomic.AddInt32(&uploads, 1) > 1 {
			return nil, errors.New("connection reset")
		}
		return &management.ScanResult{}, nil
	}
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	if code, err := runRemediation(t.Context(), cfg, deps); err != nil || code != 0 {
		t.Fatalf("code %d err %v\n%s", code, err, out.String())
	}
	reps := reportsOf(t)
	if len(reps) != 1 {
		t.Fatalf("reports = %v", reps)
	}
	// The findings after the update are not known: they are left out, not sent as zero.
	alerts := reps[0]["alerts"].(map[string]any)
	if _, ok := alerts["after"]; ok || alerts["before"].(map[string]any)["open"] != float64(148) {
		t.Errorf("alerts = %v", alerts)
	}
}

func TestRemediationKeepsItsExitCodeWhenHeretixManagementCannotBeReached(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	// The plan is read, then heretix-management goes away before the report.
	reachable := client.HTTP.Transport
	deps, out := newDeps(t, client, &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	client.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/remediation/runs" {
			return nil, errors.New("connection refused")
		}
		return reachable.RoundTrip(r)
	})}
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	code, err := runRemediation(t.Context(), cfg, deps)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	if !strings.Contains(out.String(), "Warning: could not record the run in heretix-management:") || !strings.Contains(out.String(), "connection refused") {
		t.Errorf("report:\n%s", out.String())
	}
	logs, _ := filepath.Glob(filepath.Join(cfg.LogDir, "remediate-*.log"))
	raw, _ := os.ReadFile(logs[0])
	if !strings.Contains(string(raw), "not recorded in heretix-management:") {
		t.Errorf("log:\n%s", raw)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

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

func TestRemediationWritesDownHowToRollBack(t *testing.T) {
	var uploads int32
	deps, out := newDeps(t, planServer(t, 148, 137, &uploads), &ubuntuRunner{version: "3.0.13-0ubuntu3.4", keepsOld: true}, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	if code, err := runRemediation(t.Context(), cfg, deps); err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	want := "apt-get install --allow-downgrades -o Dpkg::Options::=--force-confold libssl3t64=3.0.13-0ubuntu3.4 openssl=3.0.13-0ubuntu3.4"
	if !strings.Contains(out.String(), "To roll back (not done by heretix-cli):") || !strings.Contains(out.String(), want) {
		t.Errorf("report:\n%s", out.String())
	}
	logs, _ := filepath.Glob(filepath.Join(cfg.LogDir, "remediate-*.log"))
	raw, _ := os.ReadFile(logs[0])
	if !strings.Contains(string(raw), "rollback "+want) || !strings.Contains(string(raw), "rollback possible") {
		t.Errorf("log:\n%s", raw)
	}
}

func TestRemediationSaysWhichFixesAreNotOfferedYet(t *testing.T) {
	var uploads int32
	deps, out := newDeps(t, planServer(t, 148, 137, &uploads), &behindRunner{ubuntuRunner{version: "3.0.13-0ubuntu3.4"}}, &uploads)
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true
	code, err := runRemediation(t.Context(), cfg, deps)
	if err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	if !strings.Contains(out.String(), "Skipped, the repositories do not offer the fix yet (newest on offer: libssl3t64 3.0.13-0ubuntu3.4, openssl 3.0.13-0ubuntu3.4): openssl") ||
		!strings.Contains(out.String(), "Nothing to do on this host.") {
		t.Errorf("report:\n%s", out.String())
	}
	if uploads != 1 {
		t.Errorf("uploads = %d: nothing changed, so nothing to tell", uploads)
	}
}

// heretix-management shows why nothing was updated; the log and the commands stay here.
func TestACheckRunReportsWhatIsNotOffered(t *testing.T) {
	takeChecks(t)
	for _, apply := range []bool{false, true} {
		var uploads int32
		deps, out := newDeps(t, planServer(t, 148, 137, &uploads), &behindRunner{ubuntuRunner{version: "3.0.13-0ubuntu3.4"}}, &uploads)
		cfg := baseConfig(t)
		cfg.Apply, cfg.Yes = apply, apply
		if code, err := runRemediation(t.Context(), cfg, deps); err != nil || code != 0 {
			t.Fatalf("code %d err %v\n%s", code, err, out.String())
		}
	}
	reps := reportsOf(t)
	if len(reps) != 2 {
		t.Fatalf("reports = %v", reps)
	}
	for _, rep := range reps {
		step := rep["steps"].([]any)[0].(map[string]any)
		if rep["checkOnly"] != true || rep["repositoriesAsked"] != true || step["notOffered"] != true ||
			step["newest"] != "3.0.13-0ubuntu3.4" || step["needs"] != "3.0.13-0ubuntu3.5" {
			t.Errorf("report = %v", rep)
		}
	}
}

func TestACheckRunThatCannotBeReportedOnlyWarns(t *testing.T) {
	takeChecks(t)
	runReportsMu.Lock()
	refuseRuns[t.Name()] = true
	runReportsMu.Unlock()
	var uploads int32
	deps, out := newDeps(t, planServer(t, 148, 137, &uploads), &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	if code, err := runRemediation(t.Context(), baseConfig(t), deps); err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	if !strings.Contains(out.String(), "Warning: could not tell heretix-management") {
		t.Errorf("no warning:\n%s", out.String())
	}
}

// behindRunner is a host whose mirror has not got the fix yet: it offers only what is installed.
type behindRunner struct{ ubuntuRunner }

func (b *behindRunner) Run(ctx context.Context, c remediate.Command) (remediate.Result, error) {
	if c.Argv[0] == "apt-cache" {
		b.calls = append(b.calls, strings.Join(c.Argv, " "))
		return remediate.Result{Output: "libssl3t64 | 3.0.13-0ubuntu3.4 | noble-updates\nopenssl | 3.0.13-0ubuntu3.4 | noble-updates\n"}, nil
	}
	return b.ubuntuRunner.Run(ctx, c)
}

func TestThePlanNamesWhatIsNotUpdated(t *testing.T) {
	var out bytes.Buffer
	printPlan(&out, &management.Plan{}, []remediate.StepResult{{SourcePackage: "nss", Status: "ready", LeftOut: []string{"odd\x1b[31m name"},
		Packages: []remediate.PackageResult{{Name: "nspr", Before: "4.39"}, {Name: "nss", Before: "3.1", Needs: "3.2"}}}})
	if got := out.String(); !strings.Contains(got, `not a plain package name: "odd\x1b[31m name"`) || !strings.Contains(got, "3.1 -> 3.2") {
		t.Errorf("plan:\n%s", got)
	}
}

// The plan says nginx.service and bash. What the host says after the update is what counts.
func TestRemediationListsWhatStillRunsOldCode(t *testing.T) {
	for _, tc := range []struct {
		name                string
		services, processes []string
		err                 error
		wantServices        []any
		wantProcesses       []any
	}{
		{"restarted by its package", nil, nil, nil, []any{}, []any{}},
		{"not in the plan", []string{"cron.service"}, nil, nil, []any{"cron.service"}, []any{}},
		{"could not be checked", nil, nil, errors.New("no /proc"), []any{"nginx.service"}, []any{"bash"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var uploads int32
			client := planServer(t, 148, 137, &uploads)
			deps, out := newDeps(t, client, &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
			deps.OldCode = func() ([]string, []string, error) {
				if uploads != 2 {
					t.Errorf("looked before the update was reported (uploads = %d)", uploads)
				}
				return tc.services, tc.processes, tc.err
			}
			cfg := baseConfig(t)
			cfg.Apply, cfg.Yes = true, true
			if code, err := runRemediation(t.Context(), cfg, deps); err != nil || code != 0 {
				t.Fatalf("code = %d, err = %v", code, err)
			}
			reports := reportsOf(t)
			if len(reports) != 1 {
				t.Fatalf("reports = %v", reports)
			}
			restart := reports[0]["restart"].(map[string]any)
			if !reflect.DeepEqual(restart["services"], tc.wantServices) || !reflect.DeepEqual(restart["processes"], tc.wantProcesses) {
				t.Errorf("reported restart = %v", restart)
			}
			if got := strings.Contains(out.String(), "Restart (not done by heretix-cli)"); got != (len(tc.wantServices) > 0) {
				t.Errorf("report:\n%s", out.String())
			}
			if got := strings.Contains(out.String(), "Warning: could not check what still runs the old code"); got != (tc.err != nil) {
				t.Errorf("warning = %v:\n%s", got, out.String())
			}
		})
	}
}

func TestACheckRunDoesNotLookForOldCode(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	deps, _ := newDeps(t, client, &ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, &uploads)
	deps.OldCode = func() ([]string, []string, error) { t.Error("looked"); return nil, nil, nil }
	if code, err := runRemediation(t.Context(), baseConfig(t), deps); err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v", code, err)
	}
}
