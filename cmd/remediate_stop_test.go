package cmd

import (
	"context"
	"errors"
	"testing"
	"time"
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
