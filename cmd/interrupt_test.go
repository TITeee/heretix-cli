package cmd

import (
	"context"
	"testing"
)

// fakeExit records the exit code instead of ending the test binary.
func fakeExit(t *testing.T) *[]int {
	t.Helper()
	var codes []int
	orig := exitProcess
	exitProcess = func(code int) { codes = append(codes, code) }
	t.Cleanup(func() { exitProcess = orig })
	return &codes
}

func newTestHandler() (*interruptHandler, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	return &interruptHandler{cancel: cancel, cleanups: map[int]func(){}}, ctx
}

func TestInterruptOutsideWalkOnlyCancels(t *testing.T) {
	codes := fakeExit(t)
	h, ctx := newTestHandler()
	h.handle()
	if ctx.Err() == nil {
		t.Error("context not cancelled")
	}
	if len(*codes) != 0 {
		t.Errorf("exited %v outside a walk; want the context-aware step to stop itself", *codes)
	}
}

func TestInterruptDuringWalkExitsAfterCleanup(t *testing.T) {
	codes := fakeExit(t)
	h, _ := newTestHandler()
	cleaned := 0
	release := h.onInterrupt(func() { cleaned++ })
	defer release()
	h.walk(func() { h.handle() })
	if len(*codes) != 1 || (*codes)[0] != interruptExitCode {
		t.Fatalf("exit codes = %v, want [%d]", *codes, interruptExitCode)
	}
	if cleaned != 1 {
		t.Errorf("cleanup ran %d times, want 1", cleaned)
	}
}

func TestInterruptReleasedCleanupDoesNotRun(t *testing.T) {
	fakeExit(t)
	h, _ := newTestHandler()
	cleaned := false
	h.onInterrupt(func() { cleaned = true })()
	h.walk(func() { h.handle() })
	if cleaned {
		t.Error("a released cleanup ran")
	}
}

func TestSecondInterruptExits(t *testing.T) {
	codes := fakeExit(t)
	h, _ := newTestHandler()
	h.handle()
	h.handle()
	if len(*codes) != 1 || (*codes)[0] != interruptExitCode {
		t.Errorf("exit codes = %v, want [%d] on the second Ctrl+C", *codes, interruptExitCode)
	}
}

func TestInterruptBeforeWalkExitsAtItsStart(t *testing.T) {
	codes := fakeExit(t)
	h, _ := newTestHandler()
	h.handle() // during a context-aware step
	ran := false
	h.walk(func() { ran = true })
	if len(*codes) != 1 {
		t.Errorf("exit codes = %v, want one exit when the walk starts", *codes)
	}
	_ = ran // with the real os.Exit the walk never runs
}
