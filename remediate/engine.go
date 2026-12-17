package remediate

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TITeee/heretix-cli/management"
)

// Filter picks the plan's steps to work on; the zero value picks all.
type Filter struct {
	OnlyKEV     bool
	MinSeverity string   // critical, high, medium or low; "" for any
	Packages    []string // only the steps of these source or binary packages
	Exclude     []string // not the steps of these
}

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "na": 0}

// ValidSeverity reports whether s names a severity the filter takes.
func ValidSeverity(s string) bool { _, ok := severityRank[strings.ToLower(s)]; return ok && s != "na" }

func stepNamed(s management.Step, names []string) bool {
	for _, n := range names {
		if n == s.SourcePackage || slices.Contains(s.Packages, n) {
			return true
		}
	}
	return false
}

// Reason is why the filter leaves a step out, or "" when it keeps it.
func (f Filter) Reason(s management.Step) string {
	switch {
	case f.OnlyKEV && s.Findings.KEV == 0:
		return "no known-exploited finding (--only kev)"
	case f.MinSeverity != "" && severityRank[strings.ToLower(s.Findings.MaxSeverity)] < severityRank[strings.ToLower(f.MinSeverity)]:
		return fmt.Sprintf("worst severity %s, below %s (--min-severity)", s.Findings.MaxSeverity, f.MinSeverity)
	case len(f.Packages) > 0 && !stepNamed(s, f.Packages):
		return "not one of the packages named (--package)"
	case stepNamed(s, f.Exclude):
		return "excluded (--exclude)"
	}
	return ""
}

// Package results of the check after an update.
const (
	ResultFixed     = "fixed"     // at or above the version the fix needs
	ResultNotFixed  = "not-fixed" // still below it
	ResultUpdated   = "updated"   // changed, with no version to judge it by (a kernel's metapackage)
	ResultUnchanged = "unchanged" // did not change, with no version to judge it by
	ResultNotThere  = "not-installed"
)

// PackageResult is one package's part of a step: what it was, what it is, what it had to reach.
type PackageResult struct {
	Name   string `json:"name"`
	Before string `json:"before"`
	After  string `json:"after,omitempty"`
	Needs  string `json:"needs,omitempty"`
	Result string `json:"result,omitempty"`
}

// StepResult is one plan step as the host saw it and treated it.
type StepResult struct {
	// Key is heretix-management's grouping key for the step, used to match it to the plan. It is
	// left out of --json: it repeats SourcePackage and is not a name (it carries a NUL).
	Key           string       `json:"-"`
	SourcePackage string       `json:"sourcePackage"`
	Manager       string       `json:"manager"`
	Findings      StepFindings `json:"findings"`
	Reboot        bool         `json:"reboot"`
	Restart       StepRestart  `json:"restart"`
	// Status is "ready" (to apply), "applied", "failed" or "skipped".
	Status   string          `json:"status"`
	Reason   string          `json:"reason,omitempty"`
	Packages []PackageResult `json:"packages,omitempty"`
	Checks   []string        `json:"checks,omitempty"`
	// Result is "fixed" when every package is, "not-fixed" or "updated" otherwise; set after an apply.
	Result string `json:"result,omitempty"`
	// Record says where the package manager recorded the change (dnf transaction, apt history).
	Record string `json:"record,omitempty"`

	fix  string
	pkgs []string
}

// StepFindings and StepRestart repeat the plan's, for the result.
type StepFindings struct {
	Total       int    `json:"total"`
	KEV         int    `json:"kev"`
	MaxSeverity string `json:"maxSeverity"`
}

// StepRestart is what the plan says restarts.
type StepRestart struct {
	Known     bool     `json:"known"`
	Services  []string `json:"services"`
	Processes []string `json:"processes"`
}

// CommandResult is one command that ran.
type CommandResult struct {
	Argv    []string `json:"argv"`
	Exit    int      `json:"exit"`
	Seconds float64  `json:"seconds"`
}

// Outcome is what the engine did.
type Outcome struct {
	Mode     string          `json:"mode"` // "check" or "apply"
	Steps    []StepResult    `json:"steps"`
	Commands []CommandResult `json:"commands"`
	// Declined is true when the person said no to the final question.
	Declined bool `json:"declined,omitempty"`
}

// Engine works one plan on one host.
type Engine struct {
	Host   *Host
	Log    *RunLog
	Filter Filter
	Apply  bool
	// Confirm is asked once before anything changes; nil means yes. The states are the steps that
	// would be applied.
	Confirm func(ready []StepResult) bool
	// Show is told the plan as the host sees it, before anything runs; nil shows nothing.
	Show func(all []StepResult)
	Now  func() time.Time
}

// Evaluate checks each step of the plan against what the host has: the manager it is for, the
// names, what is installed and how it compares with the version the fix needs.
func (e *Engine) Evaluate(ctx context.Context, plan *management.Plan) ([]StepResult, error) {
	var out []StepResult
	for _, s := range plan.Steps {
		r := StepResult{
			Key: s.Key, SourcePackage: s.SourcePackage, Manager: s.Manager,
			Findings: StepFindings{Total: s.Findings.Total, KEV: s.Findings.KEV, MaxSeverity: s.Findings.MaxSeverity},
			Reboot:   s.Reboot,
			Restart:  StepRestart{Known: s.Restart.Known, Services: s.Restart.Services, Processes: s.Restart.Processes},
		}
		for _, c := range s.Checks {
			if c.Level != "ok" {
				r.Checks = append(r.Checks, c.Level+": "+c.Text)
			}
		}
		skip := func(reason string) { r.Status, r.Reason = "skipped", reason; out = append(out, r) }

		if reason := e.Filter.Reason(s); reason != "" {
			skip(reason)
			continue
		}
		if s.Manager != e.Host.Manager {
			skip(fmt.Sprintf("the plan is for %s; this host uses %s", s.Manager, e.Host.Manager))
			continue
		}
		var names []string
		for _, n := range s.Packages {
			if IsSafeToken(n) {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			skip("no package name this host can take")
			continue
		}
		have, err := e.Host.QueryInstalled(ctx, names)
		if err != nil {
			return nil, err
		}
		if len(have) == 0 {
			skip("none of its packages is installed any more")
			continue
		}
		r.fix = fixOf(e.Host.Manager, s)
		for _, n := range sortedKeys(have) {
			p := have[n]
			shown := p.Version
			r.Packages = append(r.Packages, PackageResult{Name: n, Before: shown, Needs: r.fix})
			if r.fix == "" || e.Host.older(p, r.fix) {
				r.pkgs = append(r.pkgs, n)
			}
		}
		if len(r.pkgs) == 0 {
			skip("already at the fix")
			continue
		}
		r.Status = "ready"
		out = append(out, r)
	}
	return out, nil
}

// fixOf is the version a step's packages must reach: Debian and Ubuntu name a source version; the
// rest the highest version among the targets. "" when the plan names none (a kernel's metapackage).
func fixOf(manager string, s management.Step) string {
	if manager == ManagerAPT {
		if s.Fix.DebSourceVersion != nil && IsSafeToken(*s.Fix.DebSourceVersion) {
			return *s.Fix.DebSourceVersion
		}
		return ""
	}
	best := ""
	for _, t := range s.Fix.Targets {
		if IsSafeToken(t.Version) && (best == "" || CompareRPM(t.Version, best) > 0) {
			best = t.Version
		}
	}
	return best
}

func (e *Engine) run(ctx context.Context, o *Outcome, cmd Command, label string) (Result, error) {
	e.Log.Section("%s", label)
	e.Log.Raw("argv     %s", fmt.Sprintf("%q", cmd.Argv))
	if len(cmd.Env) > 0 {
		e.Log.Raw("env      %s", strings.Join(cmd.Env, " "))
	}
	res, err := e.Host.Runner.Run(ctx, cmd)
	if err != nil {
		e.Log.Raw("error    %v", err)
		return res, err
	}
	e.Log.Output(res)
	e.Log.Raw("exit     %d  (%.1f s)", res.ExitCode, res.Duration.Seconds())
	o.Commands = append(o.Commands, CommandResult{Argv: cmd.Argv, Exit: res.ExitCode, Seconds: round1(res.Duration.Seconds())})
	return res, nil
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

// Run evaluates the plan, shows it, tries each step without changing anything, and, when it is
// asked to apply and confirmed, applies each step and checks it.
func (e *Engine) Run(ctx context.Context, plan *management.Plan) (*Outcome, error) {
	o := &Outcome{Mode: "check"}
	if e.Apply {
		o.Mode = "apply"
	}
	states, err := e.Evaluate(ctx, plan)
	if err != nil {
		return nil, err
	}
	o.Steps = states
	if e.Show != nil {
		e.Show(states)
	}
	ready := func() []*StepResult {
		var r []*StepResult
		for i := range o.Steps {
			if o.Steps[i].Status == "ready" {
				r = append(r, &o.Steps[i])
			}
		}
		return r
	}
	if len(ready()) == 0 {
		return o, nil
	}

	if up := e.Host.UpdateCommand(); up != nil {
		if res, err := e.run(ctx, o, *up, "refresh the package lists"); err != nil || res.ExitCode != 0 {
			return nil, fmt.Errorf("%s did not finish (the package lists could not be refreshed): see the log", up.Argv[0])
		}
	}
	for _, s := range ready() {
		res, err := e.run(ctx, o, e.Host.SimulateCommand(s.pkgs), "try "+s.SourcePackage+" (nothing changes)")
		if err != nil {
			return nil, err
		}
		if !e.Host.SimulateOK(res.ExitCode) {
			s.Status, s.Reason = "failed", fmt.Sprintf("the trial run failed (exit %d)", res.ExitCode)
		}
	}
	if !e.Apply {
		return o, nil
	}
	var toApply []StepResult
	for _, s := range ready() {
		toApply = append(toApply, *s)
	}
	if len(toApply) == 0 {
		return o, nil
	}
	if e.Confirm != nil && !e.Confirm(toApply) {
		o.Declined = true
		e.Log.Section("declined: nothing was changed")
		return o, nil
	}

	started := e.now().UTC().Format("2006-01-02  15:04:05")
	for _, s := range ready() {
		res, err := e.run(ctx, o, e.Host.ApplyCommand(s.pkgs), "update "+s.SourcePackage)
		if err != nil {
			s.Status, s.Reason = "failed", err.Error()
			continue
		}
		if res.ExitCode != 0 {
			s.Status, s.Reason = "failed", fmt.Sprintf("exit %d", res.ExitCode)
		} else {
			s.Status = "applied"
		}
		var rec Result
		s.Record, rec = e.Host.TransactionRecord(ctx, started)
		if rec.Output != "" {
			e.Log.Section("package manager record")
			e.Log.Output(rec)
		}
		if s.Record != "" {
			e.Log.Raw("record   %s", s.Record)
		}
	}
	e.verify(ctx, o)
	return o, nil
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// verify reads what is installed after the updates and judges each package of an applied step.
func (e *Engine) verify(ctx context.Context, o *Outcome) {
	e.Log.Section("verify")
	for i := range o.Steps {
		s := &o.Steps[i]
		if s.Status != "applied" && s.Status != "failed" {
			continue
		}
		var names []string
		for _, p := range s.Packages {
			names = append(names, p.Name)
		}
		have, err := e.Host.QueryInstalled(ctx, names)
		if err != nil {
			e.Log.Raw("%s: could not read the installed versions: %v", s.SourcePackage, err)
			continue
		}
		fixed := true
		for j := range s.Packages {
			p := &s.Packages[j]
			now, ok := have[p.Name]
			if !ok {
				p.Result = ResultNotThere
				continue
			}
			p.After = now.Version
			switch {
			case s.fix != "" && !e.Host.older(now, s.fix):
				p.Result = ResultFixed
			case s.fix != "":
				p.Result, fixed = ResultNotFixed, false
			case now.Version != p.Before:
				p.Result = ResultUpdated
			default:
				p.Result, fixed = ResultUnchanged, false
			}
			e.Log.Raw("  %-28s %s -> %s   %s", p.Name, p.Before, p.After, p.Result)
		}
		switch {
		case s.Status == "failed":
			s.Result = ResultNotFixed
		case fixed && s.fix != "":
			s.Result = ResultFixed
		case fixed:
			s.Result = ResultUpdated
		default:
			s.Result = ResultNotFixed
		}
	}
}

// Restarts are the services and processes to restart, and whether a reboot is needed, for the
// steps that were applied.
func (o *Outcome) Restarts() (services, processes []string, reboot bool) {
	seen := map[string]bool{}
	add := func(dst *[]string, xs []string) {
		for _, x := range xs {
			if !seen[x] {
				seen[x] = true
				*dst = append(*dst, x)
			}
		}
	}
	for _, s := range o.Steps {
		if s.Status != "applied" {
			continue
		}
		add(&services, s.Restart.Services)
		add(&processes, s.Restart.Processes)
		reboot = reboot || s.Reboot
	}
	sort.Strings(services)
	sort.Strings(processes)
	return services, processes, reboot
}

// ExitCode is the run's: 0 when there was nothing to do or everything is fixed, 1 when an applied
// step is not fixed or failed. A check run is 0.
func (o *Outcome) ExitCode() int {
	for _, s := range o.Steps {
		if s.Status == "failed" || (s.Status == "applied" && s.Result == ResultNotFixed) {
			return 1
		}
	}
	return 0
}

// ResultName is the one word for the run: "nothing-to-do", "checked", "all-fixed", "declined" or "not-all-fixed".
func (o *Outcome) ResultName() string {
	ready, done := 0, 0
	for _, s := range o.Steps {
		switch s.Status {
		case "ready":
			ready++
		case "applied", "failed":
			done++
		}
	}
	switch {
	case o.Declined:
		return "declined"
	case ready == 0 && done == 0:
		return "nothing-to-do"
	case o.Mode == "check":
		return "checked"
	case o.ExitCode() == 0:
		return "all-fixed"
	}
	return "not-all-fixed"
}
