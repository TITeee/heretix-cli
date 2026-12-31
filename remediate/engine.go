package remediate

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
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
	ResultFixed     = "fixed"         // at or above the version the fix needs
	ResultNotFixed  = "not-fixed"     // still below it
	ResultUpdated   = "updated"       // changed, with no version to judge it by (a kernel's metapackage)
	ResultUnchanged = "unchanged"     // did not change, with no version to judge it by
	ResultNotThere  = "not-installed" // gone since: removed, or replaced by a package of another name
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
	// LeftOut are packages of the step that are never updated: their names are not plain package names.
	LeftOut []string `json:"leftOut,omitempty"`
	// Result is "fixed" when every package that has a version to reach is at it, "not-installed" when
	// none of the packages is there any more, "not-fixed" or "updated" otherwise; set after an apply.
	Result string `json:"result,omitempty"`
	// Record says where the package manager recorded the change (dnf transaction, apt history).
	Record string `json:"record,omitempty"`
	// Rollback says whether the package manager could put the step's packages back, checked before
	// anything changes; nil when the step is not to be applied.
	Rollback *StepRollback `json:"rollback,omitempty"`

	// Needs is the highest version the plan asks for, NotOffered that the repositories do not offer
	// the fix, and Newest the newest versions they have then. Also set for a step the filter left
	// out, for heretix-management to show; the report on the host leaves those out as before.
	Needs      string `json:"-"`
	NotOffered bool   `json:"-"`
	Newest     string `json:"-"`

	// lookUp is a step the filter left out whose fix is only looked for in the repositories.
	lookUp bool
	fix    map[string]string // the version each package must reach; none for one the plan names none for
	pkgs   []string
	txID   string
	inst   map[string]Installed
}

// NoOwnTransaction is the record of a dnf step that made no transaction: it upgraded nothing, or an
// earlier step's transaction already upgraded its packages (that one's undo covers them).
const NoOwnTransaction = "no dnf transaction of its own"

// Rollback states of a step.
const (
	// RollbackPossible: every package's present version is still in the repositories.
	RollbackPossible = "possible"
	// RollbackNotPossible: a package's present version is gone from the repositories, so the
	// package manager cannot go back to it; a snapshot or backup is the way back.
	RollbackNotPossible = "not-possible"
	// RollbackUnknown: the repositories could not be asked.
	RollbackUnknown = "unknown"
)

// StepRollback is how a step could be undone. heretix-cli never rolls back by itself: Command is
// written down for the person to run.
type StepRollback struct {
	State string `json:"state"`
	// Missing are the packages whose present version the repositories no longer offer, "name version".
	Missing []string `json:"missing,omitempty"`
	// Command puts the packages back; set once the step was applied (dnf needs the transaction id).
	Command string `json:"command,omitempty"`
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
	// Stopped is true when the run was told to stop, or ran out of time, before every update was started.
	Stopped bool `json:"stopped,omitempty"`
	// RepositoriesAsked is true when the repositories said, for every step that is not at its fix,
	// what they offer.
	RepositoriesAsked bool `json:"-"`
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
	// Trying is told how many updates are about to be tried without changing anything: the package
	// lists are read first, which can take a while. nil says nothing.
	Trying func(n int)
	// Starting and Ended are told about each update, the i-th of n (from 1), when it starts and when
	// it is over, with its Status and Reason then. Each Starting is followed by its Ended. nil says
	// nothing.
	Starting func(s StepResult, i, n int)
	Ended    func(s StepResult)
	// Finishing is told that the run was asked to stop while the update of this source package was
	// under way, which is waited for; nil says nothing.
	Finishing func(sourcePackage string)
	// Waiting is told, once per command, that another package manager holds the host's lock (holder
	// is apt's words for it, "" when not known); nil says nothing.
	Waiting func(holder string, limit time.Duration)
	// LockWait is how long to wait for that lock and LockPoll how often to try again; 0 means
	// DefaultLockWait and 5 seconds.
	LockWait, LockPoll time.Duration
	// waiting is true while a command waits for the lock: nothing is under way then.
	waiting atomic.Bool
	// beforeRetry runs before a command is tried again after a wait for the lock; nil does nothing.
	beforeRetry func()
	Now         func() time.Time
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
			Needs:    e.highestTarget(s),
		}
		for _, c := range s.Checks {
			if c.Level != "ok" {
				r.Checks = append(r.Checks, c.Level+": "+c.Text)
			}
		}
		skip := func(reason string) { r.Status, r.Reason = "skipped", reason; out = append(out, r) }

		if reason := e.Filter.Reason(s); reason != "" {
			e.evaluateLeftOut(ctx, s, &r)
			skip(reason)
			continue
		}
		if s.Manager != e.Host.Manager {
			skip(fmt.Sprintf("the plan is for %s; this host uses %s", s.Manager, e.Host.Manager))
			continue
		}
		var names []string
		r.LeftOut = slices.Clone(s.LeftOut)
		for _, n := range s.Packages {
			if IsSafeToken(n) {
				names = append(names, n)
			} else if !slices.Contains(r.LeftOut, n) {
				r.LeftOut = append(r.LeftOut, n)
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
		e.compareWithFix(s, &r, have)
		for _, n := range sortedKeys(have) {
			r.Packages = append(r.Packages, PackageResult{Name: n, Before: have[n].Version, Needs: r.fix[n]})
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

// compareWithFix sets the version each installed package must reach and the packages below it, none
// when the step is at its fix.
func (e *Engine) compareWithFix(s management.Step, r *StepResult, have map[string]Installed) {
	r.fix, r.inst = fixesOf(e.Host.Manager, s, sortedKeys(have)), have
	below := false
	for _, n := range sortedKeys(have) {
		p, fix := have[n], r.fix[n]
		if fix == "" || e.Host.older(p, fix) {
			r.pkgs = append(r.pkgs, n)
			below = below || fix != ""
		}
	}
	// A package with no version to reach goes along with the others; it is no reason to update.
	if len(r.fix) > 0 && !below {
		r.pkgs = nil
	}
}

// evaluateLeftOut looks at a step the filter leaves out, so that its fix can be looked for in the
// repositories. It is never updated, and nothing that goes wrong here matters to the run.
func (e *Engine) evaluateLeftOut(ctx context.Context, s management.Step, r *StepResult) {
	if s.Manager != e.Host.Manager {
		return
	}
	names := slices.DeleteFunc(slices.Clone(s.Packages), func(n string) bool { return !IsSafeToken(n) })
	if len(names) == 0 {
		return
	}
	have, err := e.Host.QueryInstalled(ctx, names)
	if err != nil || len(have) == 0 {
		return
	}
	e.compareWithFix(s, r, have)
	r.lookUp = len(r.pkgs) > 0
}

// highestTarget is the highest version the plan has the step reach, "" when it names none.
func (e *Engine) highestTarget(s management.Step) string {
	best := ""
	for _, t := range s.Fix.Targets {
		if IsSafeToken(t.Version) && (best == "" || e.compare(t.Version, best) > 0) {
			best = t.Version
		}
	}
	return best
}

// fixesOf is the version each of the packages must reach, empty when the plan names none (a
// kernel's metapackage). Debian and Ubuntu name one source version for all. Elsewhere the plan says
// which installed version goes to which, and binaries of one source can carry versions of their own
// (nspr 4.39.0 is built from nss 3.124.0): each package gets the target of the version the plan has
// it at, and one whose version is in no target has no finding, so nothing to reach.
func fixesOf(manager string, s management.Step, names []string) map[string]string {
	fixes := map[string]string{}
	if manager == ManagerAPT {
		if s.Fix.DebSourceVersion != nil && IsSafeToken(*s.Fix.DebSourceVersion) {
			for _, n := range names {
				fixes[n] = *s.Fix.DebSourceVersion
			}
		}
		return fixes
	}
	planned := map[string]string{}
	for _, p := range s.Installed {
		planned[p.Name] = p.Version
	}
	highest := func(from string) string {
		best := ""
		for _, t := range s.Fix.Targets {
			if from != "" && CompareRPM(t.From, from) != 0 {
				continue
			}
			if IsSafeToken(t.Version) && (best == "" || CompareRPM(t.Version, best) > 0) {
				best = t.Version
			}
		}
		return best
	}
	for _, n := range names {
		from := planned[n]
		// Several kernels are installed at once, and the plan names one of their versions.
		if s.Reboot {
			from = ""
		}
		if v := highest(from); v != "" {
			fixes[n] = v
		}
	}
	return fixes
}

// DefaultLockWait is how long a command waits for another package manager to finish.
const DefaultLockWait = 10 * time.Minute

// tryUntilUnlocked runs cmd, again and again while another package manager holds the lock, which
// means it did nothing. When ctx ends during the wait it returns the context's error.
func (e *Engine) tryUntilUnlocked(ctx context.Context, cmd Command) (Result, error) {
	limit, poll := e.LockWait, e.LockPoll
	if limit <= 0 {
		limit = DefaultLockWait
	}
	if poll <= 0 {
		poll = 5 * time.Second
	}
	e.waiting.Store(false)
	var began time.Time
	for {
		res, err := e.Host.Runner.Run(ctx, cmd)
		if err != nil {
			return res, err
		}
		holder, locked := e.Host.LockedOut(res)
		if !locked {
			if !began.IsZero() {
				e.Log.Raw("waited   %.0f s for another package manager", time.Since(began).Seconds())
			}
			return res, nil
		}
		if began.IsZero() {
			began = time.Now()
			e.Log.Raw("waiting  another package manager holds the lock (up to %s): %s", limit, holder)
			if e.Waiting != nil {
				e.Waiting(holder, limit)
			}
		} else if time.Since(began) >= limit {
			return res, nil
		}
		e.waiting.Store(true)
		select {
		case <-ctx.Done():
			// Still waiting, for whenStopped, which may look only now.
			return res, ctx.Err()
		case <-time.After(poll):
		}
		e.waiting.Store(false)
		if e.beforeRetry != nil {
			e.beforeRetry()
		}
	}
}

// failure is why a command failed.
func (e *Engine) failure(res Result) string {
	if _, locked := e.Host.LockedOut(res); locked {
		return LockHeld
	}
	return fmt.Sprintf("exit %d", res.ExitCode)
}

// LockHeld is the reason of a step that waited for another package manager in vain.
const LockHeld = "another package manager kept the lock"

func (e *Engine) run(ctx context.Context, o *Outcome, cmd Command, label string) (Result, error) {
	e.Log.Section("%s", label)
	e.Log.Raw("argv     %s", fmt.Sprintf("%q", cmd.Argv))
	if len(cmd.Env) > 0 {
		e.Log.Raw("env      %s", strings.Join(cmd.Env, " "))
	}
	res, err := e.tryUntilUnlocked(ctx, cmd)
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
// asked to apply and confirmed, applies each step and checks it. When ctx ends before the first
// update it is an error and nothing was changed; later, the update under way is finished, no
// other is started, and what was applied is checked as usual.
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
	var leftOut []*StepResult
	for i := range o.Steps {
		if o.Steps[i].lookUp {
			leftOut = append(leftOut, &o.Steps[i])
		}
	}
	if len(ready())+len(leftOut) == 0 {
		o.RepositoriesAsked = true
		return o, nil
	}

	if e.Trying != nil && len(ready()) > 0 {
		e.Trying(len(ready()))
	}
	if up := e.Host.UpdateCommand(); up != nil {
		if res, err := e.run(ctx, o, *up, "refresh the package lists"); err != nil || res.ExitCode != 0 {
			if ctx.Err() != nil {
				return nil, stoppedEarly(ctx)
			}
			if len(ready()) == 0 {
				return o, nil // only looking: there is nothing to update that this would stop
			}
			if _, locked := e.Host.LockedOut(res); err == nil && locked {
				return nil, fmt.Errorf("%s: %s, so nothing was changed", up.Argv[0], LockHeld)
			}
			return nil, fmt.Errorf("%s did not finish (the package lists could not be refreshed): see the log", up.Argv[0])
		}
	}
	asked := e.checkRepositories(ctx, o, ready())
	// Asked apart, so that nothing about these can get in the way of the updates to apply.
	o.RepositoriesAsked = e.lookUpOffers(ctx, o, leftOut) && asked
	for _, s := range ready() {
		res, err := e.run(ctx, o, e.Host.SimulateCommand(s.pkgs), "try "+s.SourcePackage+" (nothing changes)")
		if err != nil {
			return nil, err
		}
		if !e.Host.SimulateOK(res.ExitCode) {
			s.Status, s.Reason = "failed", fmt.Sprintf("the trial run failed (exit %d)", res.ExitCode)
		}
	}
	// A command killed by the stop looks like one that failed.
	if ctx.Err() != nil {
		return nil, stoppedEarly(ctx)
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

	if ctx.Err() != nil {
		return nil, stoppedEarly(ctx)
	}

	started := e.now().UTC().Format("2006-01-02  15:04:05")
	// dnf's "last transaction" is whatever ran last: when a step upgrades nothing (the repositories
	// are behind, or an earlier step already brought its packages along), it is the step before's.
	// Only a new id is a step's own.
	_, lastTx, _ := e.Host.TransactionRecord(ctx, started)
	// From here on the host changes: ctx only says whether to start another update.
	stop := ctx
	ctx = context.WithoutCancel(ctx)
	// What the package manager waited for made transactions of its own, which are not a step's.
	e.beforeRetry = func() { _, lastTx, _ = e.Host.TransactionRecord(ctx, started) }
	defer func() { e.beforeRetry = nil }()
	notStarted := func(s *StepResult) {
		o.Stopped = true
		s.Status, s.Reason = "skipped", NotStarted
		e.Log.Section("%s: %s", s.SourcePackage, NotStarted)
	}
	ended := func(s *StepResult) {
		if e.Ended != nil {
			e.Ended(*s)
		}
	}
	for i, s := range ready() {
		if stop.Err() != nil {
			notStarted(s)
			continue
		}
		if e.Starting != nil {
			e.Starting(*s, i+1, len(toApply))
		}
		told := e.whenStopped(stop, s.SourcePackage)
		// With stop, so that a wait for the lock can end: the update itself does not (Command.Finish).
		res, err := e.run(stop, o, e.Host.ApplyCommand(s.pkgs), "update "+s.SourcePackage)
		told()
		if err != nil && stop.Err() != nil {
			notStarted(s)
			ended(s)
			continue
		}
		if err != nil {
			s.Status, s.Reason = "failed", err.Error()
			ended(s)
			continue
		}
		if res.ExitCode != 0 {
			s.Status, s.Reason = "failed", e.failure(res)
		} else {
			s.Status = "applied"
		}
		ended(s)
		var rec Result
		s.Record, s.txID, rec = e.Host.TransactionRecord(ctx, started)
		if e.Host.Manager == ManagerDNF {
			if s.txID == "" || s.txID == lastTx {
				s.Record, s.txID = NoOwnTransaction, ""
			} else {
				lastTx = s.txID
			}
		}
		if rec.Output != "" {
			e.Log.Section("package manager record")
			e.Log.Output(rec)
		}
		if s.Record != "" {
			e.Log.Raw("record   %s", s.Record)
		}
		if s.Rollback != nil {
			s.Rollback.Command = e.Host.RollbackCommand(s.before(), s.txID)
			if s.Rollback.Command != "" {
				e.Log.Raw("rollback %s   (%s; not run by heretix-cli)", s.Rollback.Command, s.Rollback.State)
			}
		}
	}
	if o.Stopped && !slices.ContainsFunc(o.Steps, func(s StepResult) bool { return s.Status == "applied" || s.Status == "failed" }) {
		return nil, stoppedEarly(stop)
	}
	e.verify(ctx, o)
	return o, nil
}

// NotStarted is the reason of a step left out because the run was stopped before its turn.
const NotStarted = "not started: the run was stopped before it"

func stoppedEarly(ctx context.Context) error {
	return fmt.Errorf("stopped before anything was changed: %w", ctx.Err())
}

// whenStopped calls Finishing if stop ends before the returned function is called, which waits for
// a call under way: both write to the same place.
func (e *Engine) whenStopped(stop context.Context, sourcePackage string) (done func()) {
	if e.Finishing == nil {
		return func() {}
	}
	said := make(chan struct{})
	cancel := context.AfterFunc(stop, func() {
		defer close(said)
		if e.waiting.Load() {
			return
		}
		e.Finishing(sourcePackage)
	})
	return func() {
		if !cancel() {
			<-said
		}
	}
}

// NotOffered starts the reason of a step skipped because the repositories do not offer its fix yet.
const NotOffered = "the repositories do not offer the fix yet"

// checkRepositories asks the repositories, once for every step about to be tried, which versions
// they offer. A step whose fix is not on offer yet is skipped (a rebuild such as Rocky's or Alma's
// comes some days after Red Hat's fix; a mirror can be behind): upgrading would change nothing, or
// not enough. For the others it says whether the version each package has now is still on offer:
// if it is not, the package manager cannot put it back.
// It returns whether the repositories answered.
func (e *Engine) checkRepositories(ctx context.Context, o *Outcome, steps []*StepResult) bool {
	if len(steps) == 0 {
		return true
	}
	offered := e.offers(ctx, o, steps, "what the repositories offer (for the fix and for a rollback; nothing changes)")
	for _, s := range steps {
		if offered != nil {
			if newest, ok := e.fixOnOffer(s, offered); !ok {
				s.Status, s.Reason = "skipped", NotOffered+" (newest on offer: "+newest+")"
				s.NotOffered, s.Newest = true, e.newestVersions(s, offered)
				e.Log.Line("%-28s skipped: %s", s.SourcePackage, s.Reason)
				continue
			}
		}
		rb := &StepRollback{State: RollbackPossible}
		if offered == nil {
			rb.State = RollbackUnknown
		} else {
			before := s.before()
			for _, name := range s.pkgs {
				if !offered[name][before[name]] {
					rb.State = RollbackNotPossible
					rb.Missing = append(rb.Missing, name+" "+before[name])
				}
			}
		}
		s.Rollback = rb
		if rb.State == RollbackNotPossible {
			e.Log.Line("%-28s rollback not possible: %s no longer in the repositories", s.SourcePackage, strings.Join(rb.Missing, ", "))
		} else {
			e.Log.Line("%-28s rollback %s", s.SourcePackage, rb.State)
		}
	}
	return offered != nil
}

// lookUpOffers says of the steps the filter left out whether the repositories offer their fix.
func (e *Engine) lookUpOffers(ctx context.Context, o *Outcome, steps []*StepResult) bool {
	if len(steps) == 0 {
		return true
	}
	offered := e.offers(ctx, o, steps, "what the repositories offer of the updates left out (they are not updated)")
	if offered == nil {
		return false
	}
	for _, s := range steps {
		if _, ok := e.fixOnOffer(s, offered); !ok {
			s.NotOffered, s.Newest = true, e.newestVersions(s, offered)
			e.Log.Line("%-28s %s", s.SourcePackage, NotOffered)
		}
	}
	return true
}

// offers asks the repositories for the versions of the steps' packages; nil when they did not answer.
func (e *Engine) offers(ctx context.Context, o *Outcome, steps []*StepResult, why string) map[string]map[string]bool {
	var names []string
	for _, s := range steps {
		names = append(names, s.pkgs...)
	}
	res, err := e.run(ctx, o, e.Host.AvailableCommand(names), why)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return e.Host.ParseAvailable(res.Output)
}

func (e *Engine) newestOf(versions map[string]bool) string {
	best := ""
	for v := range versions {
		if best == "" || e.compare(v, best) > 0 {
			best = v
		}
	}
	return best
}

// newestVersions are the newest versions on offer of the packages that have to reach the fix, each
// once (packages of one source mostly share theirs), at most three; "" when there are none.
func (e *Engine) newestVersions(s *StepResult, offered map[string]map[string]bool) string {
	var out []string
	for _, name := range s.pkgs {
		if s.fix[name] == "" && len(s.fix) > 0 {
			continue
		}
		// dnf writes the epoch out even when there is none.
		if v := strings.TrimPrefix(e.newestOf(offered[name]), "0:"); v != "" && !slices.Contains(out, v) && len(out) < 3 {
			out = append(out, v)
		}
	}
	return strings.Join(out, ", ")
}

// fixOnOffer says whether the repositories offer, for at least one of the step's packages, a
// version that reaches the fix; and the newest version on offer, for the reason when they do not.
// On dnf a package's version is its source's, so it is compared with the fix. On apt the fix is a
// source version: it is compared only for a package whose version is its source's (most); for one
// that is not (a metapackage, a different numbering), any newer version is taken as reaching it.
func (e *Engine) fixOnOffer(s *StepResult, offered map[string]map[string]bool) (string, bool) {
	var shown []string
	for _, name := range s.pkgs {
		newest := e.newestOf(offered[name])
		if newest == "" {
			shown = append(shown, name+" none")
			continue
		}
		shown = append(shown, name+" "+newest)
		p, fix := s.inst[name], s.fix[name]
		switch {
		case fix == "" && len(s.fix) > 0:
			// It only goes along: what is on offer for it says nothing about the fix.
			shown = shown[:len(shown)-1]
		case fix == "":
			if e.compare(newest, p.Version) > 0 {
				return "", true
			}
		case e.Host.Manager == ManagerAPT && p.Version != p.SourceVersion:
			if e.compare(newest, p.Version) > 0 {
				return "", true
			}
		default:
			if e.compare(newest, fix) >= 0 {
				return "", true
			}
		}
	}
	return strings.Join(shown, ", "), false
}

func (e *Engine) compare(a, b string) int {
	if e.Host.Manager == ManagerAPT {
		return CompareDpkg(a, b)
	}
	return CompareRPMFix(a, b)
}

// before is the version each package to update has now.
func (s *StepResult) before() map[string]string {
	m := map[string]string{}
	for _, p := range s.Packages {
		for _, n := range s.pkgs {
			if p.Name == n {
				m[n] = p.Before
			}
		}
	}
	return m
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
		fixed, there := true, false
		for j := range s.Packages {
			p := &s.Packages[j]
			now, ok := have[p.Name]
			if !ok {
				p.Result = ResultNotThere
				e.Log.Raw("  %-28s %s -> not installed any more", p.Name, p.Before)
				continue
			}
			there = true
			p.After = now.Version
			switch fix := s.fix[p.Name]; {
			case fix != "" && !e.Host.older(now, fix):
				p.Result = ResultFixed
			case fix != "":
				p.Result, fixed = ResultNotFixed, false
			case now.Version != p.Before:
				p.Result = ResultUpdated
			default:
				p.Result = ResultUnchanged
				// Beside packages that are judged it only went along.
				fixed = fixed && len(s.fix) > 0
			}
			e.Log.Raw("  %-28s %s -> %s   %s", p.Name, p.Before, p.After, p.Result)
		}
		switch {
		case s.Status == "failed":
			s.Result = ResultNotFixed
		case !there:
			s.Result = ResultNotThere
		case fixed && len(s.fix) > 0:
			s.Result = ResultFixed
		case fixed:
			s.Result = ResultUpdated
		default:
			s.Result = ResultNotFixed
		}
	}
}

// Restarts are the services and processes the plan expects to need a restart, and whether a reboot
// is needed, for the steps that were applied.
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
// step is not fixed or failed, or the run was stopped before every update. A check run is 0.
func (o *Outcome) ExitCode() int {
	if o.Stopped {
		return 1
	}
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
