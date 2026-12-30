package remediate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func recordProgress(e *Engine) *[]string {
	told := &[]string{}
	e.Trying = func(n int) { *told = append(*told, fmt.Sprintf("try %d", n)) }
	e.Starting = func(s StepResult, i, n int) {
		*told = append(*told, fmt.Sprintf("start %s %d/%d", s.SourcePackage, i, n))
	}
	e.Ended = func(s StepResult) { *told = append(*told, fmt.Sprintf("end %s %s", s.SourcePackage, s.Status)) }
	return told
}

func TestEachUpdateIsAnnouncedWhenItStartsAndEnds(t *testing.T) {
	plan := planOf(
		debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high"),
		debStep("curl", []string{"curl"}, "8.5.0-2ubuntu10.6", 0, "low"),
	)
	for _, c := range []struct {
		name  string
		setup func(*fakeHost, *Engine)
		want  string
	}{
		{"applied", func(*fakeHost, *Engine) {}, "try 2|start openssl 1/2|end openssl applied|start curl 2/2|end curl applied"},
		{"failed", func(h *fakeHost, _ *Engine) { h.failApply = true }, "try 2|start openssl 1/2|end openssl failed|start curl 2/2|end curl failed"},
		{"checked only", func(_ *fakeHost, e *Engine) { e.Apply = false }, "try 2"},
		{"declined", func(_ *fakeHost, e *Engine) { e.Confirm = func([]StepResult) bool { return false } }, "try 2"},
	} {
		h := twoUpdates()
		e := newEngine(t, h)
		told := recordProgress(e)
		c.setup(h, e)
		if _, err := e.Run(t.Context(), plan); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(*told, "|"); got != c.want {
			t.Errorf("%s: told %s, want %s", c.name, got, c.want)
		}
	}
}

// lockedHost has another package manager at work, which the person stops waiting for.
type lockedHost struct {
	*fakeHost
	stop context.CancelFunc
}

func (l *lockedHost) Run(ctx context.Context, c Command) (Result, error) {
	if strings.HasPrefix(strings.Join(c.Argv, " "), "apt-get install --only-upgrade -y") {
		l.stop()
		return Result{ExitCode: 100, Output: "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 42 (apt)"}, nil
	}
	return l.fakeHost.Run(ctx, c)
}

// An announced update always ends, also one that only waited: its line would stay open.
func TestAnUpdateThatOnlyWaitedIsAnnouncedAsNotStarted(t *testing.T) {
	h := twoUpdates()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e := newEngine(t, h)
	e.Host.Runner = &lockedHost{fakeHost: h, stop: cancel}
	e.LockPoll = time.Hour
	told := recordProgress(e)
	if _, err := e.Run(ctx, planOf(debStep("openssl", []string{"openssl"}, "3.0.13-0ubuntu3.5", 1, "high"), debStep("curl", []string{"curl"}, "8.5.0-2ubuntu10.6", 0, "low"))); !errors.Is(err, context.Canceled) {
		t.Fatalf("nothing was changed: err = %v", err)
	}
	if got := strings.Join(*told, "|"); got != "try 2|start openssl 1/2|end openssl skipped" {
		t.Errorf("told %s", got)
	}
}
