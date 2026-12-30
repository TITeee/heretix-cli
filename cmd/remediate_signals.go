package cmd

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// finishTimeout is the time allowed, once updates were applied, to tell heretix-management.
const finishTimeout = 10 * time.Minute

// stopSignals are what asks a run to stop. A hangup (the SSH connection is lost) is one of them:
// left alone it would end heretix-cli at once, and the package manager with it. Under nohup it
// stays ignored.
func stopSignals() []os.Signal {
	s := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		s = append(s, syscall.SIGHUP)
	}
	return s
}

// surviveClosedOutput makes a write to a closed pipe (`remediate | tee` after Ctrl+C) an error
// instead of the end of the process. Notify rather than Ignore: commands would inherit that.
func surviveClosedOutput() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}

// finishContext is for the work after an update: the run's own context may have ended already.
// Nothing is being changed by then, so a further signal stops it.
func finishContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.WithoutCancel(ctx), stopSignals()...)
	ctx, cancel := context.WithTimeout(ctx, finishTimeout)
	return ctx, func() { cancel(); stop() }
}
