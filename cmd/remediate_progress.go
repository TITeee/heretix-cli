package cmd

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/TITeee/heretix-cli/remediate"
	"github.com/TITeee/heretix-cli/termsafe"
)

// clearLine goes back to the start of the terminal's line and empties it.
const clearLine = "\r\x1b[K"

// liveWidth is the most a line that is drawn again and again may take: one that wraps cannot be
// drawn over.
const liveWidth = 79

// progress says which update is under way. An update can take minutes and prints nothing itself
// (its output goes to the log). On a terminal one line per update counts the seconds; anywhere
// else, such as the journal of a nightly run, an update gets a line when it starts and one when it
// ends.
type progress struct {
	out io.Writer
	// live is the same place as out when that is a terminal, not filtered as out is; nil otherwise.
	live io.Writer
	tick time.Duration

	mu sync.Mutex
	// The update under way: its place and name, and what changes; label is "" between updates.
	label, change string
	since         time.Time
	stop          chan struct{}
}

func newProgress(out, live io.Writer) *progress {
	return &progress{out: out, live: live, tick: time.Second}
}

// say prints a line of its own, also in the middle of an update.
func (p *progress) say(format string, a ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	drawn := p.label != "" && p.live != nil
	if drawn {
		io.WriteString(p.live, clearLine)
	}
	fmt.Fprintf(p.out, format+"\n", a...)
	if drawn {
		p.draw()
	}
}

func (p *progress) started(s remediate.StepResult, i, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i == 1 {
		fmt.Fprintln(p.out)
	}
	p.label, p.change, p.since = fmt.Sprintf("[%d/%d] %s", i, n, s.SourcePackage), changeOf(s), time.Now()
	if p.live == nil {
		fmt.Fprintf(p.out, "%s %s ...\n", p.label, p.change)
		return
	}
	p.draw()
	stop := make(chan struct{})
	p.stop = stop
	go func() {
		t := time.NewTicker(p.tick)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			p.mu.Lock()
			// Another update, or none, may be under way by now.
			if p.stop == stop {
				p.draw()
			}
			p.mu.Unlock()
		}
	}()
}

func (p *progress) ended(s remediate.StepResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	took := time.Since(p.since).Round(time.Second)
	how := fmt.Sprintf("done (%s)", took)
	switch s.Status {
	case "failed":
		how = fmt.Sprintf("FAILED (%s, %s)", s.Reason, took)
	case "skipped":
		how = "not started"
	}
	if p.live == nil {
		fmt.Fprintf(p.out, "%s %s\n", p.label, how)
	} else {
		close(p.stop)
		p.stop = nil
		io.WriteString(p.live, clearLine)
		fmt.Fprintf(p.out, "%s %s ... %s\n", p.label, p.change, how)
	}
	p.label = ""
}

// draw needs mu held and an update under way.
func (p *progress) draw() {
	end := fmt.Sprintf(" ... %s", time.Since(p.since).Truncate(time.Second))
	line := []rune(termsafe.Text(p.label + " " + p.change))
	if room := liveWidth - len(end); len(line) > room {
		line = append(line[:room-1], '…')
	}
	io.WriteString(p.live, clearLine+string(line)+end)
}
