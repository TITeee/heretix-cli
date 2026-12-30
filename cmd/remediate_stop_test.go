package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
)

func TestUnlessDoneStopsWaiting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	stuck := make(chan struct{})
	defer close(stuck)
	start := time.Now()
	_, err := unlessDone(ctx, func() (int, error) { <-stuck; return 1, nil })
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Errorf("err = %v after %s", err, time.Since(start))
	}

	own := errors.New("own")
	if v, err := unlessDone(context.Background(), func() (int, error) { return 7, own }); v != 7 || err != own {
		t.Errorf("got %d, %v", v, err)
	}
}

// stoppedRunner is an Ubuntu host whose run is told to stop while the update is under way.
type stoppedRunner struct {
	ubuntuRunner
	stop context.CancelFunc
}

func (s *stoppedRunner) Run(ctx context.Context, c remediate.Command) (remediate.Result, error) {
	if c.Finish {
		s.stop()
	}
	return s.ubuntuRunner.Run(ctx, c)
}

func TestAStoppedRunStillTellsHeretixManagementWhatItApplied(t *testing.T) {
	var uploads int32
	client := planServer(t, 148, 137, &uploads)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	deps, out := newDeps(t, client, &stoppedRunner{ubuntuRunner: ubuntuRunner{version: "3.0.13-0ubuntu3.4"}, stop: cancel}, &uploads)
	refresh := deps.Refresh
	deps.Refresh = func(ctx context.Context) (*management.ScanResult, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return refresh(ctx)
	}
	cfg := baseConfig(t)
	cfg.Apply, cfg.Yes = true, true

	code, err := runRemediation(ctx, cfg, deps)
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v\n%s", code, err, out.String())
	}
	if uploads != 2 || len(reportsOf(t)) != 1 {
		t.Errorf("uploads = %d, reports = %d", uploads, len(reportsOf(t)))
	}
	for _, want := range []string{"Stopping once the update of openssl has finished", "Open findings: 148 -> 137"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, out.String())
		}
	}
}
