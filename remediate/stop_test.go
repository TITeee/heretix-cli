package remediate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// stoppingHost is told to stop when a command that starts with `at` runs, as by Ctrl+C.
type stoppingHost struct {
	*fakeHost
	at   string
	stop context.CancelFunc
}

func (s *stoppingHost) Run(ctx context.Context, c Command) (Result, error) {
	if s.stop != nil && strings.HasPrefix(strings.Join(c.Argv, " "), s.at) {
		s.stop()
		s.stop = nil
	}
	// As ExecRunner: a command that may be stopped does not outlive the context.
	if ctx.Err() != nil && !c.Finish {
		return Result{ExitCode: -1}, nil
	}
	return s.fakeHost.Run(ctx, c)
}

func twoUpdates() *fakeHost {
	h := ubuntu()
	h.installed["curl"] = Installed{Version: "8.5.0-2ubuntu10.5", SourceVersion: "8.5.0-2ubuntu10.5"}
	h.upgrades["curl"] = Installed{Version: "8.5.0-2ubuntu10.6", SourceVersion: "8.5.0-2ubuntu10.6"}
	return h
}

func TestAStopLetsTheUpdateUnderWayFinishAndStartsNoOther(t *testing.T) {
	h := twoUpdates()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e := newEngine(t, h)
	e.Apply = true
	e.Host.Runner = &stoppingHost{fakeHost: h, at: "apt-get install --only-upgrade -y", stop: cancel}
	var told []string
	e.Finishing = func(s string) { told = append(told, s) }

	o, err := e.Run(ctx, planOf(
		debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high"),
		debStep("curl", []string{"curl"}, "8.5.0-2ubuntu10.6", 0, "low"),
	))
	if err != nil {
		t.Fatal(err)
	}
	if first := o.Steps[0]; first.Status != "applied" || first.Result != ResultFixed {
		t.Errorf("the update under way: %+v", first)
	}
	if second := o.Steps[1]; second.Status != "skipped" || second.Reason != NotStarted {
		t.Errorf("the next update: %+v", second)
	}
	if o.ExitCode() != 1 || o.ResultName() != "not-all-fixed" {
		t.Errorf("exit %d, %s: a stopped run is not a success", o.ExitCode(), o.ResultName())
	}
	if !slices.Equal(told, []string{"openssl"}) {
		t.Errorf("told = %q", told)
	}
}

func TestAStopBeforeTheFirstUpdateChangesNothing(t *testing.T) {
	for _, at := range []string{"apt-get update", "apt-cache", "apt-get install --only-upgrade --simulate"} {
		h := twoUpdates()
		ctx, cancel := context.WithCancel(t.Context())
		e := newEngine(t, h)
		e.Apply = true
		e.Host.Runner = &stoppingHost{fakeHost: h, at: at, stop: cancel}
		_, err := e.Run(ctx, planOf(debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high")))
		if !errors.Is(err, context.Canceled) || h.ran("apt-get install --only-upgrade -y") {
			t.Errorf("stopped at %q: err = %v, calls = %q", at, err, h.argvs())
		}
		cancel()
	}

	// While the question is on screen: a yes after it does not count.
	h := twoUpdates()
	ctx, cancel := context.WithCancel(t.Context())
	e := newEngine(t, h)
	e.Apply = true
	e.Confirm = func([]StepResult) bool { cancel(); return true }
	if _, err := e.Run(ctx, planOf(debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high"))); err == nil || h.ran("apt-get install --only-upgrade -y") {
		t.Errorf("stopped at the question: err = %v, calls = %q", err, h.argvs())
	}
}

func TestOnlyTheCommandThatChangesTheHostIsNotStopped(t *testing.T) {
	for _, m := range []string{ManagerAPT, ManagerDNF} {
		h := &Host{Manager: m}
		if !h.ApplyCommand([]string{"x"}).Finish {
			t.Errorf("%s: an update may be ended halfway", m)
		}
		if h.SimulateCommand([]string{"x"}).Finish || h.AvailableCommand([]string{"x"}).Finish {
			t.Errorf("%s: a command that changes nothing cannot be stopped", m)
		}
	}
}
