package cmd

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/remediate"
	"github.com/TITeee/heretix-cli/termsafe"
)

// screen is a terminal: what is written to it, and what a person would see in the end.
type screen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *screen) written() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *screen) seen() string {
	lines := strings.Split(s.written(), "\n")
	for i, l := range lines {
		lines[i] = l[strings.LastIndex(l, clearLine)+1:]
		lines[i] = strings.TrimPrefix(lines[i], strings.TrimPrefix(clearLine, "\r"))
	}
	return strings.Join(lines, "\n")
}

func step(name, before, needs, status, reason string) remediate.StepResult {
	return remediate.StepResult{SourcePackage: name, Status: status, Reason: reason, Packages: []remediate.PackageResult{{Name: name, Before: before, Needs: needs}}}
}

func TestProgressWithoutATerminalIsPlainLines(t *testing.T) {
	var out bytes.Buffer
	p := newProgress(&out, nil)
	p.started(step("glibc", "2.36-9", "2.36-9+deb12u15", "ready", ""), 1, 3)
	p.say("Waiting for another package manager")
	p.ended(step("glibc", "", "", "applied", ""))
	p.started(step("perl", "5.36.0-7", "5.36.0-7+deb12u4", "ready", ""), 2, 3)
	p.ended(step("perl", "", "", "failed", "exit 100"))
	p.started(step("curl", "1", "2", "ready", ""), 3, 3)
	p.ended(step("curl", "", "", "skipped", remediate.NotStarted))
	want := `
[1/3] glibc 2.36-9 -> 2.36-9+deb12u15 ...
Waiting for another package manager
[1/3] glibc done (0s)
[2/3] perl 5.36.0-7 -> 5.36.0-7+deb12u4 ...
[2/3] perl FAILED (exit 100, 0s)
[3/3] curl 1 -> 2 ...
[3/3] curl not started
`
	if out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestProgressOnATerminalLeavesOneLinePerUpdate(t *testing.T) {
	s := &screen{}
	p := newProgress(termsafe.Writer(s), s)
	p.tick = time.Millisecond
	p.started(step("glibc", "1", "2", "ready", ""), 1, 2)
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(s.written(), clearLine) < 5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if strings.Count(s.written(), clearLine) < 5 {
		t.Fatalf("the line is not drawn again: %q", s.written())
	}
	p.say("Stopping once the update has finished")
	p.ended(step("glibc", "", "", "applied", ""))
	p.started(step("perl", "3", "4", "ready", ""), 2, 2)
	p.ended(step("perl", "", "", "failed", "exit 100"))
	want := `
Stopping once the update has finished
[1/2] glibc 1 -> 2 ... done (0s)
[2/2] perl 3 -> 4 ... FAILED (exit 100, 0s)
`
	if got := s.seen(); got != want {
		t.Errorf("seen:\n%s\nwant:\n%s", got, want)
	}
	before := s.written()
	time.Sleep(20 * time.Millisecond)
	if s.written() != before {
		t.Errorf("still drawing after the last update: %q", s.written()[len(before):])
	}
}

// What a plan names must not move the cursor, and a line that wraps could not be drawn over.
func TestProgressOnATerminalIsSafeAndShort(t *testing.T) {
	s := &screen{}
	p := newProgress(termsafe.Writer(s), s)
	p.started(step("a\x1b[2J", strings.Repeat("1", 80), strings.Repeat("2", 80), "ready", ""), 1, 1)
	drawn := strings.TrimPrefix(s.written(), "\n"+clearLine)
	if strings.Contains(drawn, "\x1b") || len([]rune(drawn)) > liveWidth || !strings.HasSuffix(drawn, "… ... 0s") {
		t.Errorf("drawn: %q (%d)", drawn, len([]rune(drawn)))
	}
	p.ended(step("a", "", "", "applied", ""))
	if last := s.seen(); strings.Contains(last, "\x1b") || !strings.Contains(last, strings.Repeat("2", 80)) {
		t.Errorf("seen: %q", last)
	}
}
