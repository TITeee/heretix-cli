package remediate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const aptHeld = "Reading package lists...\nE: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 61 (unattended-upgr)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?\n"

// busyHost answers a command that starts with `at` as if another package manager held the lock, for
// `times` runs.
type busyHost struct {
	*fakeHost
	at    string
	held  Result
	times int
	tries int
	onTry func()
}

func (b *busyHost) Run(ctx context.Context, c Command) (Result, error) {
	if strings.HasPrefix(strings.Join(c.Argv, " "), b.at) {
		b.tries++
		if b.onTry != nil {
			b.onTry()
		}
		if b.tries <= b.times {
			return b.held, nil
		}
	}
	return b.fakeHost.Run(ctx, c)
}

func TestLockedOutTellsAHeldLockFromOtherFailures(t *testing.T) {
	apt, dnf := &Host{Manager: ManagerAPT}, &Host{Manager: ManagerDNF}
	for _, c := range []struct {
		name string
		host *Host
		res  Result
		want bool
	}{
		{"dpkg frontend", apt, Result{ExitCode: 100, Output: aptHeld}, true},
		{"package lists", apt, Result{ExitCode: 100, Output: "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 7 (apt-get)\nE: Unable to lock directory /var/lib/apt/lists/"}, true},
		{"downloads", apt, Result{ExitCode: 100, Output: "E: Could not get lock /var/cache/apt/archives/lock. It is held by process 7 (apt)"}, true},
		{"holder not known", apt, Result{ExitCode: 100, Output: "E: Could not get lock /var/lib/dpkg/lock-frontend - open (11: Resource temporarily unavailable)"}, true},
		{"another language", apt, Result{ExitCode: 100, Output: "E: ロック /var/lib/dpkg/lock-frontend が取得できませんでした。プロセス 61 (apt) が保持しています"}, true},
		{"read-only disk", apt, Result{ExitCode: 100, Output: "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (30: Read-only file system)"}, false},
		{"not root", apt, Result{ExitCode: 100, Output: "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)"}, false},
		{"no such package", apt, Result{ExitCode: 100, Output: "E: Unable to locate package x"}, false},
		{"done", apt, Result{ExitCode: 0, Output: aptHeld}, false},
		{"dnf lock", dnf, Result{ExitCode: 200, Output: "RPMDB already locked by 185"}, true},
		{"dnf updates on offer", dnf, Result{ExitCode: 100}, false},
		{"dnf failed", dnf, Result{ExitCode: 1}, false},
	} {
		if _, got := c.host.LockedOut(c.res); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func lockEngine(t *testing.T, b *busyHost, wait time.Duration) (*Engine, *[]string) {
	e := newEngine(t, b.fakeHost)
	e.Apply = true
	e.Host.Runner = b
	e.LockWait, e.LockPoll = wait, time.Millisecond
	var told []string
	e.Waiting = func(holder string, _ time.Duration) { told = append(told, holder) }
	return e, &told
}

func TestARunWaitsForAnotherPackageManager(t *testing.T) {
	openssl := debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high")
	for _, at := range []string{"apt-get update", "apt-get install --only-upgrade -y"} {
		b := &busyHost{fakeHost: ubuntu(), at: at, held: Result{ExitCode: 100, Output: aptHeld}, times: 3}
		e, told := lockEngine(t, b, time.Minute)
		o, err := e.Run(t.Context(), planOf(openssl))
		if err != nil || o.Steps[0].Result != ResultFixed || b.tries != 4 {
			t.Fatalf("%s: err %v, %d tries", at, err, b.tries)
		}
		if len(*told) != 1 || !strings.Contains((*told)[0], "process 61 (unattended-upgr)") {
			t.Errorf("%s: told = %q", at, *told)
		}
	}
}

// The dnf that was waited for made a transaction. A step that then upgrades nothing must not take
// it for its own: the undo written down would undo somebody else's update.
func TestTheTransactionOfTheOtherDnfIsNotTaken(t *testing.T) {
	h := rhel()
	h.tx = 41
	h.upgrades = nil
	b := &busyHost{fakeHost: h, at: "dnf upgrade", held: Result{ExitCode: 200}, times: 2}
	b.onTry = func() {
		if b.tries == 1 {
			h.tx = 42
		}
	}
	e, _ := lockEngine(t, b, time.Minute)
	h.offered = map[string][]string{"openssl": {"1:3.2.2-6.el9_5.1"}, "openssl-libs": {"1:3.2.2-6.el9_5.1"}}
	o, err := e.Run(t.Context(), planOf(rpmStep("1:3.2.2-6.el9_5.1")))
	if err != nil || b.tries != 3 {
		t.Fatalf("err %v, %d tries, %+v", err, b.tries, o)
	}
	if s := o.Steps[0]; s.Record != NoOwnTransaction || strings.Contains(s.Rollback.Command, "42") {
		t.Errorf("record = %q, rollback = %+v", s.Record, s.Rollback)
	}
}

func TestTheWaitForTheLockHasALimit(t *testing.T) {
	openssl := debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high")
	held := Result{ExitCode: 100, Output: aptHeld}

	b := &busyHost{fakeHost: ubuntu(), at: "apt-get update", held: held, times: 1 << 30}
	e, _ := lockEngine(t, b, 20*time.Millisecond)
	if _, err := e.Run(t.Context(), planOf(openssl)); err == nil || !strings.Contains(err.Error(), LockHeld) {
		t.Errorf("package lists: err = %v", err)
	}

	b = &busyHost{fakeHost: ubuntu(), at: "apt-get install --only-upgrade -y", held: held, times: 1 << 30}
	e, _ = lockEngine(t, b, 20*time.Millisecond)
	o, err := e.Run(t.Context(), planOf(openssl))
	if err != nil || o.Steps[0].Status != "failed" || o.Steps[0].Reason != LockHeld || o.ExitCode() != 1 {
		t.Errorf("update: err = %v, %+v", err, o)
	}
}

func TestAStopEndsTheWaitForTheLock(t *testing.T) {
	openssl := debStep("openssl", []string{"libssl3t64", "openssl"}, "3.0.13-0ubuntu3.5", 1, "high")
	for _, at := range []string{"apt-get update", "apt-get install --only-upgrade -y"} {
		ctx, cancel := context.WithCancel(t.Context())
		b := &busyHost{fakeHost: ubuntu(), at: at, held: Result{ExitCode: 100, Output: aptHeld}, times: 1 << 30}
		e, _ := lockEngine(t, b, time.Hour)
		e.LockPoll = time.Hour
		e.Waiting = func(string, time.Duration) { time.AfterFunc(20*time.Millisecond, cancel) }
		e.Finishing = func(s string) { t.Errorf("%s: told that the update of %s is under way", at, s) }
		o, err := e.Run(ctx, planOf(openssl))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, %+v", at, err, o)
		}
		if b.tries != 1 {
			t.Errorf("%s: %d tries", at, b.tries)
		}
		cancel()
	}
}
