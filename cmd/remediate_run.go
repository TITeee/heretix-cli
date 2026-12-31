package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
)

// remediateConfig is what a remediate run was asked to do.
type remediateConfig struct {
	Apply     bool
	Yes       bool
	NoRefresh bool
	JSON      bool
	Hostname  string
	Filter    remediate.Filter
	LogDir    string
	KeepLogs  int
	NoLog     bool
	CLIVer    string
}

// remediateDeps is what a run needs from the machine; tests give it fakes.
type remediateDeps struct {
	Client  *management.Client
	Runner  remediate.Runner
	Manager string
	// Refresh collects the host's SBOM, uploads it and has it scanned; it returns what the scan found.
	Refresh func(ctx context.Context) (*management.ScanResult, error)
	// OldCode names the services, and the processes outside one, that run code replaced on disk.
	OldCode func() (services, processes []string, err error)
	// Ask says whether the person agrees to apply; nil only when --yes is set.
	Ask    func(n int) bool
	Stdout io.Writer // the report; stderr when --json
	// Live is where Stdout goes when that is a terminal, for a line drawn again and again; nil otherwise.
	Live io.Writer
	Now  func() time.Time
	// Secrets are never written to the log (the access token).
	Secrets []string
}

// Alert counts around a run.
type alertCounts struct {
	Open int `json:"open"`
	KEV  int `json:"kev"`
}

// remediateResult is the JSON a run prints with --json.
type remediateResult struct {
	Run        string `json:"run"`
	CLIVersion string `json:"cliVersion"`
	Host       string `json:"host"`
	Asset      struct {
		ID     string `json:"id"`
		OSName string `json:"osName"`
	} `json:"asset"`
	StartedAt       string `json:"startedAt"`
	FinishedAt      string `json:"finishedAt"`
	Mode            string `json:"mode"`
	PlanGeneratedAt string `json:"planGeneratedAt"`
	Options         struct {
		OnlyKEV     bool     `json:"onlyKev"`
		MinSeverity string   `json:"minSeverity,omitempty"`
		Packages    []string `json:"packages,omitempty"`
		Exclude     []string `json:"exclude,omitempty"`
		Refresh     bool     `json:"refresh"`
	} `json:"options"`
	Steps    []remediate.StepResult    `json:"steps"`
	Commands []remediate.CommandResult `json:"commands"`
	Alerts   struct {
		Before alertCounts  `json:"before"`
		After  *alertCounts `json:"after,omitempty"`
	} `json:"alerts"`
	Restart struct {
		Services  []string `json:"services"`
		Processes []string `json:"processes"`
	} `json:"restart"`
	Reboot   bool   `json:"reboot"`
	Result   string `json:"result"`
	ExitCode int    `json:"exitCode"`
	Log      string `json:"log,omitempty"`
	// Reported says whether heretix-management recorded the run (only after an apply);
	// ReportError says why not. A failed report does not change the exit code.
	Reported    *bool  `json:"reported,omitempty"`
	ReportError string `json:"reportError,omitempty"`
}

func newRunID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(b[0:4]), hex.EncodeToString(b[4:6]), hex.EncodeToString(b[6:8]), hex.EncodeToString(b[8:10]), hex.EncodeToString(b[10:]))
}

// runRemediation is one run, start to end: refresh, plan, try, apply, check, report. It returns the
// exit code, and an error for what stopped it before it could say how it went (exit 2).
func runRemediation(ctx context.Context, cfg remediateConfig, d remediateDeps) (int, error) {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	res := &remediateResult{Run: newRunID(), CLIVersion: cfg.CLIVer, Host: cfg.Hostname, StartedAt: started.UTC().Format(time.RFC3339)}

	var log *remediate.RunLog
	if !cfg.NoLog {
		var err error
		if log, err = remediate.OpenRunLog(cfg.LogDir, started, d.Secrets...); err != nil {
			return 2, err
		}
		defer log.Close()
		res.Log = log.Path()
		log.Raw("heretix-cli remediate %s", cfg.CLIVer)
		log.Raw("run      %s", res.Run)
		log.Raw("host     %s", cfg.Hostname)
		log.Raw("started  %s", res.StartedAt)
		log.Raw("options  %s", describeOptions(cfg))
	}
	fail := func(err error) (int, error) {
		if log != nil {
			log.Section("stopped")
			log.Raw("%v", err)
		}
		return 2, err
	}
	say := func(format string, a ...any) { fmt.Fprintf(d.Stdout, format+"\n", a...) }

	if !cfg.NoRefresh {
		say("Refreshing heretix-management with this host's packages...")
		scan, err := d.Refresh(ctx)
		if err != nil {
			return fail(fmt.Errorf("refresh: %w", err))
		}
		if log != nil {
			log.Section("refresh")
			log.Line("uploaded and scanned%s", describeScan(scan))
		}
	}

	plan, err := d.Client.Plan(ctx, cfg.Hostname)
	if err != nil {
		return fail(fmt.Errorf("plan: %w%s", err, planHint(err)))
	}
	res.Asset.ID, res.Asset.OSName, res.PlanGeneratedAt = plan.Asset.ID, plan.Asset.OSName, plan.GeneratedAt
	res.Alerts.Before = alertCounts{Open: plan.AlertCount, KEV: plan.KEVCount}
	if log != nil {
		log.Section("plan  (generated %s, %d step(s))", plan.GeneratedAt, len(plan.Steps))
		log.Line("%d open finding(s), %d known exploited; %d step(s) a host can take", plan.AlertCount, plan.KEVCount, len(plan.Steps))
	}

	prog := newProgress(d.Stdout, d.Live)
	engine := &remediate.Engine{
		Host:   &remediate.Host{Runner: d.Runner, Manager: d.Manager},
		Log:    log,
		Filter: cfg.Filter,
		Apply:  cfg.Apply,
		Now:    now,
		Show: func(all []remediate.StepResult) {
			say("")
			printPlan(d.Stdout, plan, all)
		},
		Trying: func(n int) {
			say("")
			say("Checking the repositories and trying %d update(s) (this changes nothing)...", n)
		},
		Starting: prog.started,
		Ended:    prog.ended,
		Waiting: func(holder string, limit time.Duration) {
			if holder != "" {
				holder = ": " + holder
			}
			prog.say("Waiting up to %.0f minutes for another package manager to finish%s", limit.Minutes(), holder)
		},
		Finishing: func(sourcePackage string) {
			prog.say("Stopping once the update of %s has finished: ended halfway it could leave packages half installed.", sourcePackage)
		},
	}
	if cfg.Apply && !cfg.Yes {
		engine.Confirm = func(ready []remediate.StepResult) bool {
			if d.Ask == nil {
				return false
			}
			// Whether it can be undone is part of deciding to do it.
			say("")
			printRollbackBefore(d.Stdout, ready)
			return d.Ask(len(ready))
		}
	}
	out, err := engine.Run(ctx, plan)
	if err != nil {
		return fail(err)
	}
	res.Mode, res.Steps, res.Commands = out.Mode, out.Steps, out.Commands

	applied := 0
	for _, s := range out.Steps {
		if s.Status == "applied" || s.Status == "failed" {
			applied++
		}
	}
	if applied > 0 {
		var cancel context.CancelFunc
		ctx, cancel = finishContext(ctx)
		defer cancel()
		// What changed on the host is told to heretix-management, which resolves the alerts it fixed.
		say("")
		say("Telling heretix-management what changed...")
		scan, err := d.Refresh(ctx)
		if err != nil {
			say("Warning: could not refresh heretix-management after the update: %v", err)
			log.Section("refresh after the update")
			log.Raw("failed: %v", err)
		} else {
			if log != nil {
				log.Section("refresh after the update")
				log.Line("uploaded and scanned%s", describeScan(scan))
			}
			if after, err := d.Client.Plan(ctx, cfg.Hostname); err == nil {
				res.Alerts.After = &alertCounts{Open: after.AlertCount, KEV: after.KEVCount}
			}
		}
	}

	// The plan's list is from before the update. Packages restart some services themselves, so what
	// still runs old code is looked up now.
	services, processes, reboot := out.Restarts()
	if applied > 0 {
		if s, p, err := d.OldCode(); err != nil {
			say("Warning: could not check what still runs the old code, so the restarts below are the plan's: %v", err)
			log.Raw("could not check what still runs the old code (the restarts are the plan's): %v", err)
		} else {
			services, processes = s, p
		}
	}
	res.Restart.Services, res.Restart.Processes, res.Reboot = nonNil(services), nonNil(processes), reboot
	res.Result, res.ExitCode = out.ResultName(), out.ExitCode()
	res.FinishedAt = now().UTC().Format(time.RFC3339)
	res.Options.OnlyKEV, res.Options.MinSeverity, res.Options.Packages, res.Options.Exclude, res.Options.Refresh =
		cfg.Filter.OnlyKEV, cfg.Filter.MinSeverity, cfg.Filter.Packages, cfg.Filter.Exclude, !cfg.NoRefresh

	if applied > 0 {
		// A summary only: the log and the commands' output stay on this host.
		err := d.Client.ReportRun(ctx, runReport(res, out))
		ok := err == nil
		res.Reported = &ok
		if err != nil {
			res.ReportError = err.Error() + planHint(err)
		}
	} else if plan.TakesChecks {
		// Nothing changed, but which updates the repositories do not offer is worth knowing there.
		report := runReport(res, out)
		report.CheckOnly = true
		if err := d.Client.ReportRun(ctx, report); err != nil {
			say("Warning: could not tell heretix-management which updates can be applied: %v%s", err, planHint(err))
		}
	}

	say("")
	printReport(d.Stdout, res, out)
	if log != nil {
		log.Section("report")
		if res.Alerts.After != nil {
			log.Line("%d open finding(s) (%d known exploited), before %d (%d)", res.Alerts.After.Open, res.Alerts.After.KEV, res.Alerts.Before.Open, res.Alerts.Before.KEV)
		}
		if len(services) > 0 {
			log.Raw("restart  %s", strings.Join(services, " "))
		}
		if len(processes) > 0 {
			log.Raw("also     %s   (processes outside a service: log out and in, end and start them again, or reboot)", strings.Join(processes, " "))
		}
		log.Raw("reboot   %s", map[bool]string{true: "needed", false: "not needed"}[reboot])
		if res.Reported != nil {
			if *res.Reported {
				log.Raw("recorded in heretix-management's audit log")
			} else {
				log.Raw("not recorded in heretix-management: %s", res.ReportError)
			}
		}
		log.Raw("")
		log.Raw("finished %s  result: %s  exit %d", res.FinishedAt, res.Result, res.ExitCode)
		_ = log.Close()
		if n, err := remediate.PruneLogs(cfg.LogDir, cfg.KeepLogs); err == nil && n > 0 {
			say("Removed %d older log(s); the last %d are kept in %s.", n, cfg.KeepLogs, cfg.LogDir)
		}
	}
	if cfg.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return 2, err
		}
	}
	return res.ExitCode, nil
}

// runReport is the summary heretix-management gets of a run.
func runReport(res *remediateResult, out *remediate.Outcome) management.RunReport {
	r := management.RunReport{Hostname: res.Host, Run: res.Run, CLIVersion: res.CLIVersion, Result: res.Result, ExitCode: res.ExitCode, Reboot: res.Reboot, RepositoriesAsked: out.RepositoriesAsked}
	r.Steps = make([]management.RunReportStep, 0, len(res.Steps))
	for _, s := range res.Steps {
		step := management.RunReportStep{SourcePackage: s.SourcePackage, Status: s.Status, Result: s.Result}
		if s.NotOffered || s.Status == "failed" || s.Result == remediate.ResultNotFixed {
			step.NotOffered, step.Newest, step.Needs = s.NotOffered, s.Newest, s.Needs
		}
		step.Findings.Total, step.Findings.KEV = s.Findings.Total, s.Findings.KEV
		r.Steps = append(r.Steps, step)
	}
	r.Alerts.Before = management.RunReportCounts{Open: res.Alerts.Before.Open, KEV: res.Alerts.Before.KEV}
	if a := res.Alerts.After; a != nil {
		r.Alerts.After = &management.RunReportCounts{Open: a.Open, KEV: a.KEV}
	}
	r.Restart.Services, r.Restart.Processes = res.Restart.Services, res.Restart.Processes
	return r
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func describeOptions(c remediateConfig) string {
	var o []string
	if c.Apply {
		o = append(o, "--apply")
	}
	if c.Yes {
		o = append(o, "--yes")
	}
	if c.Filter.OnlyKEV {
		o = append(o, "--only kev")
	}
	if c.Filter.MinSeverity != "" {
		o = append(o, "--min-severity "+c.Filter.MinSeverity)
	}
	for _, p := range c.Filter.Packages {
		o = append(o, "--package "+p)
	}
	for _, p := range c.Filter.Exclude {
		o = append(o, "--exclude "+p)
	}
	if c.NoRefresh {
		o = append(o, "--no-refresh")
	}
	if len(o) == 0 {
		return "(none: check only)"
	}
	return strings.Join(o, " ")
}

func describeScan(s *management.ScanResult) string {
	switch {
	case s == nil:
		return ""
	case s.Paused:
		return " (automatic scans are paused in heretix-management: the plan is from its last scan)"
	}
	return fmt.Sprintf(": %d new, %d resolved", s.NewAlerts, s.ResolvedAlerts)
}

// planHint explains what a refused plan request most likely means.
func planHint(err error) string {
	var api *management.APIError
	if !errors.As(err, &api) {
		return ""
	}
	switch {
	case api.Location != "":
		return "\n  --url must be heretix-management's own URL; it answered with a redirect, usually to its login page"
	case api.Status == 401:
		return "\n  The access token was not accepted: check HERETIX_MANAGEMENT_TOKEN"
	case api.Status == 403:
		return "\n  The token needs the remediate scope (and import and scan, unless --no-refresh): Settings -> Access Tokens"
	case api.Status == 404:
		return "\n  heretix-management does not know this host (is its hostname the one in the console?), or its version is older than this heretix-cli: update it"
	}
	return ""
}

// printRollbackBefore says, before anything changes, which updates the package manager could not
// undo: the version installed now is gone from the repositories.
func printRollbackBefore(w io.Writer, steps []remediate.StepResult) {
	var possible, notPossible, unknown []string
	for _, s := range steps {
		if s.Rollback == nil || (s.Status != "ready" && s.Status != "failed") {
			continue
		}
		switch s.Rollback.State {
		case remediate.RollbackPossible:
			possible = append(possible, s.SourcePackage)
		case remediate.RollbackNotPossible:
			notPossible = append(notPossible, s.SourcePackage)
		default:
			unknown = append(unknown, s.SourcePackage)
		}
	}
	if len(notPossible) > 0 {
		fmt.Fprintf(w, "Cannot be rolled back by the package manager (the version installed now is no longer in the repositories): %s\n", strings.Join(notPossible, ", "))
		fmt.Fprintln(w, "  Take a snapshot or backup first if you may need to go back.")
	}
	if len(unknown) > 0 {
		fmt.Fprintf(w, "Could not check whether these can be rolled back: %s\n", strings.Join(unknown, ", "))
	}
	if len(possible) > 0 && len(notPossible)+len(unknown) == 0 {
		fmt.Fprintf(w, "All %d update(s) can be rolled back by the package manager.\n", len(possible))
	} else if len(possible) > 0 {
		fmt.Fprintf(w, "Can be rolled back by the package manager: %s\n", strings.Join(possible, ", "))
	}
}

// printRollbackAfter writes down how to undo what was applied. heretix-cli never runs it.
func printRollbackAfter(w io.Writer, steps []remediate.StepResult) {
	var lines []string
	var gone []string
	for _, s := range steps {
		if s.Rollback == nil || (s.Status != "applied" && s.Status != "failed") {
			continue
		}
		if s.Rollback.State == remediate.RollbackNotPossible {
			gone = append(gone, fmt.Sprintf("  %-22s %s", truncate(s.SourcePackage, 22), strings.Join(s.Rollback.Missing, ", ")))
			continue
		}
		switch {
		case s.Rollback.Command != "":
			lines = append(lines, fmt.Sprintf("  %-22s %s", truncate(s.SourcePackage, 22), s.Rollback.Command))
		case s.Record == remediate.NoOwnTransaction:
			lines = append(lines, fmt.Sprintf("  %-22s no transaction of its own: nothing upgraded here, or upgraded with an earlier update (undo that one)", truncate(s.SourcePackage, 22)))
		}
	}
	if len(lines) > 0 {
		fmt.Fprintln(w, "To roll back (not done by heretix-cli):")
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}
	if len(gone) > 0 {
		fmt.Fprintln(w, "No package manager rollback (the old version is no longer in the repositories; restore from a snapshot or backup):")
		for _, l := range gone {
			fmt.Fprintln(w, l)
		}
	}
}

// printPlan shows the plan as this host sees it, KEV first, one line per step.
func printPlan(w io.Writer, plan *management.Plan, steps []remediate.StepResult) {
	fmt.Fprintf(w, "Plan for %s (%s), made %s: %d open finding(s), %d known exploited\n", plan.Asset.Hostname, plan.Asset.OSName, plan.GeneratedAt, plan.AlertCount, plan.KEVCount)
	if len(steps) == 0 {
		fmt.Fprintln(w, "  no OS update in the plan")
		return
	}
	fmt.Fprintf(w, "  %-3s %-22s %-46s %-12s %-7s %s\n", "#", "update", "installed -> needs", "findings", "reboot", "")
	for i, s := range steps {
		kev := ""
		if s.Findings.KEV > 0 {
			kev = fmt.Sprintf(" (%d KEV)", s.Findings.KEV)
		}
		note := ""
		switch s.Status {
		case "skipped":
			note = "skipped: " + s.Reason
		case "failed":
			note = "failed: " + s.Reason
		}
		fmt.Fprintf(w, "  %-3d %-22s %-46s %-12s %-7s %s\n", i+1, truncate(s.SourcePackage, 22), truncate(changeOf(s), 46),
			fmt.Sprintf("%d%s", s.Findings.Total, kev), map[bool]string{true: "yes", false: "no"}[s.Reboot], note)
		if len(s.LeftOut) > 0 {
			// Quoted: a name that is not a plain one can hold anything, terminal codes included.
			fmt.Fprintf(w, "      not updated, not a plain package name: %s\n", strings.Trim(fmt.Sprintf("%q", s.LeftOut), "[]"))
		}
	}
	if n := plan.NotApplied; n.Dependencies+n.Products+n.NoFix > 0 {
		fmt.Fprintf(w, "  Not an OS update here: %d dependency change(s), %d product(s), %d finding group(s) with no fix: see the Remediation tab or its Markdown plan.\n", n.Dependencies, n.Products, n.NoFix)
	}
}

// changeOf is "installed -> needs" of a step. One package stands for it: the first that is not at the
// version it has to reach.
func changeOf(s remediate.StepResult) string {
	if len(s.Packages) == 0 {
		return ""
	}
	p := s.Packages[max(0, slices.IndexFunc(s.Packages, func(p remediate.PackageResult) bool { return p.Needs != "" && p.Needs != p.Before }))]
	if p.Needs == "" {
		return p.Before
	}
	return p.Before + " -> " + p.Needs
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// printReport says how the run went.
func printReport(w io.Writer, r *remediateResult, out *remediate.Outcome) {
	counts := map[string]int{}
	for _, s := range out.Steps {
		counts[s.Status]++
	}
	// Known only after the plan was shown: the repositories were asked, or the run was stopped.
	for _, s := range out.Steps {
		if s.Status == "skipped" && (strings.HasPrefix(s.Reason, remediate.NotOffered) || s.Reason == remediate.NotStarted) {
			fmt.Fprintf(w, "Skipped, %s: %s\n", s.Reason, s.SourcePackage)
		}
	}
	switch {
	case out.Declined:
		fmt.Fprintln(w, "Nothing was changed: not confirmed.")
	case r.Mode == "check" && counts["ready"] > 0:
		printRollbackBefore(w, out.Steps)
		fmt.Fprintf(w, "Check only: %d update(s) would be applied. Run again with --apply to apply them.\n", counts["ready"])
	case counts["applied"]+counts["failed"] == 0:
		fmt.Fprintln(w, "Nothing to do on this host.")
	default:
		for _, s := range out.Steps {
			if s.Status != "applied" && s.Status != "failed" {
				continue
			}
			word := map[string]string{remediate.ResultFixed: "fixed", remediate.ResultUpdated: "updated", remediate.ResultNotFixed: "NOT FIXED", remediate.ResultNotThere: "not installed any more"}[s.Result]
			fmt.Fprintf(w, "  %-22s %s", truncate(s.SourcePackage, 22), word)
			if s.Status == "failed" {
				fmt.Fprintf(w, "  (%s)", s.Reason)
			}
			if s.Record != "" {
				fmt.Fprintf(w, "   %s", s.Record)
			}
			fmt.Fprintln(w)
		}
		if r.Alerts.After != nil {
			fmt.Fprintf(w, "Open findings: %d -> %d (known exploited %d -> %d)\n", r.Alerts.Before.Open, r.Alerts.After.Open, r.Alerts.Before.KEV, r.Alerts.After.KEV)
		}
		printRollbackAfter(w, out.Steps)
	}
	if len(r.Restart.Services) > 0 {
		fmt.Fprintf(w, "Restart (not done by heretix-cli): %s\n", strings.Join(r.Restart.Services, " "))
	}
	if len(r.Restart.Processes) > 0 {
		fmt.Fprintf(w, "Also loaded by processes outside a service (log out and in, end and start them again, or reboot): %s\n", strings.Join(r.Restart.Processes, " "))
	}
	if r.Reboot {
		fmt.Fprintln(w, "A reboot is needed for the kernel update to take effect (heretix-cli does not reboot).")
	}
	if r.Reported != nil && !*r.Reported {
		fmt.Fprintf(w, "Warning: could not record the run in heretix-management: %s\n", r.ReportError)
	}
	if r.Log != "" {
		fmt.Fprintf(w, "Log: %s\n", r.Log)
	}
}
