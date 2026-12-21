package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
)

// interruptExitCode is the shell's code for a run ended by Ctrl+C (128 + SIGINT).
const interruptExitCode = 130

// exitProcess is os.Exit, replaced in tests.
var exitProcess = os.Exit

// interruptHandler decides what Ctrl+C does. It always cancels the run's context, which
// the API calls and the image download honour. The package collection and the local
// checks walk the filesystem without one, so during them (see walk) it ends the run at
// once, with exit code 130, after the registered cleanups (an extracted image) have run.
// A second Ctrl+C ends the run wherever it is.
type interruptHandler struct {
	cancel context.CancelFunc

	mu       sync.Mutex
	walking  int
	received bool
	nextID   int
	cleanups map[int]func()
}

// interruptContext returns a context cancelled by Ctrl+C, and the handler that the
// filesystem walks and cleanups are registered with. stop releases the signal.
func interruptContext() (ctx context.Context, h *interruptHandler, stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	h = &interruptHandler{cancel: cancel, cleanups: map[int]func(){}}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				h.handle()
			case <-done:
				return
			}
		}
	}()
	return ctx, h, func() {
		signal.Stop(ch)
		close(done)
		cancel()
	}
}

func (h *interruptHandler) handle() {
	h.cancel()
	h.mu.Lock()
	exitNow := h.walking > 0 || h.received
	h.received = true
	var cleanups []func()
	if exitNow {
		for _, c := range h.cleanups {
			cleanups = append(cleanups, c)
		}
		h.cleanups = map[int]func(){}
	}
	h.mu.Unlock()
	if !exitNow {
		return
	}
	for _, c := range cleanups {
		c()
	}
	fmt.Fprintln(os.Stderr, "\nInterrupted.")
	exitProcess(interruptExitCode)
}

// walk runs fn, a step that does not watch the context, so that Ctrl+C during it ends
// the run at once. A Ctrl+C that came before it started ends the run before it starts.
func (h *interruptHandler) walk(fn func()) {
	h.mu.Lock()
	pending := h.received
	h.walking++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.walking--
		h.mu.Unlock()
	}()
	if pending {
		h.handle()
	}
	fn()
}

// onInterrupt registers a cleanup to run when Ctrl+C ends the run. The returned
// function unregisters it; it does not run it.
func (h *interruptHandler) onInterrupt(cleanup func()) (release func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := h.nextID
	h.nextID++
	h.cleanups[id] = cleanup
	return func() {
		h.mu.Lock()
		delete(h.cleanups, id)
		h.mu.Unlock()
	}
}
