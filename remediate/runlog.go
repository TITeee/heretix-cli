package remediate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DefaultLogDir is where the logs of a run are kept.
const DefaultLogDir = "/var/log/heretix-cli"

// DefaultKeepLogs is how many runs' logs are kept; older ones are deleted when a run ends.
const DefaultKeepLogs = 30

// A credential inside a repository address ("https://user:pass@host/...") is not written to the log.
var urlCredentials = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)

// A bearer token, in any case.
var bearerToken = regexp.MustCompile(`(?i)\bbearer\s+\S+`)

// RunLog is the text log of one run: one file, written as the run goes, mode 0600. It never holds
// the access token or the credentials of a repository address.
type RunLog struct {
	path    string
	file    *os.File
	secrets []string
	now     func() time.Time
}

// OpenRunLog creates the log of a run that starts at start, in dir (created, 0700, when missing).
// secrets are values that must never be written, such as the access token.
func OpenRunLog(dir string, start time.Time, secrets ...string) (*RunLog, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("log directory: %w", err)
	}
	base := filepath.Join(dir, "remediate-"+start.UTC().Format("20060102T150405Z"))
	path := base + ".log"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	// A run that started in the same second. "_" sorts after ".", so PruneLogs still sees the order.
	for n := 2; n < 10 && errors.Is(err, fs.ErrExist); n++ {
		path = fmt.Sprintf("%s_%d.log", base, n)
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	}
	if err != nil {
		return nil, fmt.Errorf("log file: %w", err)
	}
	var kept []string
	for _, s := range secrets {
		if s != "" {
			kept = append(kept, s)
		}
	}
	return &RunLog{path: path, file: f, secrets: kept, now: time.Now}, nil
}

// Path is the log file.
func (l *RunLog) Path() string { return l.path }

// Mask removes from text what must not be logged.
func (l *RunLog) Mask(text string) string {
	for _, s := range l.secrets {
		text = strings.ReplaceAll(text, s, "***")
	}
	text = urlCredentials.ReplaceAllString(text, "${1}***:***@")
	return bearerToken.ReplaceAllString(text, "Bearer ***")
}

// Line writes one line with the time of day (UTC).
func (l *RunLog) Line(format string, a ...any) {
	if l == nil {
		return
	}
	l.write(l.now().UTC().Format("15:04:05") + "  " + fmt.Sprintf(format, a...))
}

// Raw writes a line as it is (headers and notes without a time).
func (l *RunLog) Raw(format string, a ...any) { l.write(fmt.Sprintf(format, a...)) }

// (A nil *RunLog is a log that is not kept: every method does nothing.)

// Section starts a part of the log.
func (l *RunLog) Section(format string, a ...any) {
	l.write("")
	l.write("== " + fmt.Sprintf(format, a...))
}

// Output writes what a command printed, line by line with the time, and says what was cut.
func (l *RunLog) Output(r Result) {
	if l == nil {
		return
	}
	text := strings.TrimRight(r.Output, "\n")
	if text != "" {
		for _, line := range strings.Split(text, "\n") {
			l.Line("%s", strings.TrimRight(line, "\r"))
		}
	}
	if r.Cut > 0 {
		l.Raw("          ... %d bytes in the middle of the output left out (the first and last %d KB are kept) ...", r.Cut, MaxOutput/2/1024)
	}
}

func (l *RunLog) write(line string) {
	if l == nil || l.file == nil {
		return
	}
	_, _ = l.file.WriteString(l.Mask(line) + "\n")
}

// Close ends the log.
func (l *RunLog) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// PruneLogs deletes the oldest run logs in dir, keeping the newest keep of them. Only files this
// command writes (remediate-*.log) are touched. It returns how many it deleted.
func PruneLogs(dir string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	matches, err := filepath.Glob(filepath.Join(dir, "remediate-*.log"))
	if err != nil {
		return 0, err
	}
	sort.Strings(matches) // the name holds the start time, so name order is time order
	deleted := 0
	for len(matches)-deleted > keep {
		if err := os.Remove(matches[deleted]); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}
