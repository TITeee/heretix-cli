package remediate

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestRunLogMasksWhatMustNotBeWritten(t *testing.T) {
	dir := t.TempDir()
	log, err := OpenRunLog(filepath.Join(dir, "logs"), time.Date(2026, 12, 17, 2, 15, 3, 0, time.UTC), "hx_secret-token")
	if err != nil {
		t.Fatal(err)
	}
	log.Line("token hx_secret-token and header Authorization: Bearer hx_other")
	log.Output(Result{Output: "Get:3 https://user:s3cret@repo.example.com/apt noble InRelease\nHit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n"})
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log.Path())
	text := string(raw)
	for _, leak := range []string{"hx_secret-token", "hx_other", "s3cret", "user:"} {
		if strings.Contains(text, leak) {
			t.Errorf("the log holds %q:\n%s", leak, text)
		}
	}
	for _, kept := range []string{"https://***:***@repo.example.com/apt", "http://archive.ubuntu.com/ubuntu", "Bearer ***"} {
		if !strings.Contains(text, kept) {
			t.Errorf("the log lost %q:\n%s", kept, text)
		}
	}
}

func TestRunLogFileIsPrivateAndNamedByStartTime(t *testing.T) {
	dir := t.TempDir()
	log, err := OpenRunLog(filepath.Join(dir, "logs"), time.Date(2026, 12, 17, 2, 15, 3, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if filepath.Base(log.Path()) != "remediate-20261217T021503Z.log" {
		t.Errorf("path = %s", log.Path())
	}
	// Windows has no Unix file modes.
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(log.Path())
		if info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, want 0600", info.Mode().Perm())
		}
		dirInfo, _ := os.Stat(filepath.Dir(log.Path()))
		if dirInfo.Mode().Perm() != 0o700 {
			t.Errorf("directory mode = %v, want 0700", dirInfo.Mode().Perm())
		}
	}
	// A second run of the same second does not overwrite the first.
	// A second run in the same second has a log of its own, and the older one is pruned first.
	second, err := OpenRunLog(filepath.Dir(log.Path()), time.Date(2026, 12, 17, 2, 15, 3, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if filepath.Base(second.Path()) != "remediate-20261217T021503Z_2.log" {
		t.Errorf("path = %s", second.Path())
	}
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(log.Path()), "*.log"))
	sort.Strings(matches)
	if len(matches) != 2 || matches[1] != second.Path() {
		t.Errorf("order of the logs = %v", matches)
	}
}

func TestPruneLogsKeepsTheNewestAndTouchesNothingElse(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"remediate-20261201T000000Z.log", "remediate-20261202T000000Z.log", "remediate-20261203T000000Z.log", "remediate-20261204T000000Z.log", "other.log", "remediate-notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := PruneLogs(dir, 2)
	if err != nil || n != 2 {
		t.Fatalf("PruneLogs = %d, %v, want 2", n, err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	var names []string
	for _, p := range left {
		names = append(names, filepath.Base(p))
	}
	want := "other.log remediate-20261203T000000Z.log remediate-20261204T000000Z.log remediate-notes.txt"
	if strings.Join(names, " ") != want {
		t.Errorf("left = %v, want %s", names, want)
	}
}

func TestCappedBufferKeepsTheHeadAndTheTail(t *testing.T) {
	b := &cappedBuffer{limit: 10}
	for _, s := range []string{"0123", "4567", "89ab", "cdef"} {
		_, _ = b.Write([]byte(s))
	}
	if got := b.String(); got != "01234bcdef" {
		t.Errorf("kept %q, want the first 5 and the last 5 bytes", got)
	}
	if b.cut() != 6 {
		t.Errorf("cut = %d, want 6", b.cut())
	}
	small := &cappedBuffer{limit: 100}
	_, _ = small.Write([]byte("short"))
	if small.String() != "short" || small.cut() != 0 {
		t.Errorf("a small output is kept whole: %q (%d cut)", small.String(), small.cut())
	}
}

func TestExecRunnerRunsWithoutAShell(t *testing.T) {
	res, err := ExecRunner{}.Run(t.Context(), Command{Argv: []string{"echo", "a;b", "$HOME", "`x`"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("echo: %v, exit %d", err, res.ExitCode)
	}
	if strings.TrimSpace(res.Output) != "a;b $HOME `x`" {
		t.Errorf("output = %q: the arguments reached a shell", res.Output)
	}
	res, err = ExecRunner{}.Run(t.Context(), Command{Argv: []string{"sh", "-c", "echo out; echo err >&2; exit 3"}, Env: []string{"HERETIX_TEST=1"}})
	if err != nil || res.ExitCode != 3 || !strings.Contains(res.Output, "out") || !strings.Contains(res.Output, "err") {
		t.Errorf("exit/combined output = %d %q %v", res.ExitCode, res.Output, err)
	}
	if _, err := (ExecRunner{}).Run(t.Context(), Command{Argv: []string{"/nonexistent/program"}}); err == nil {
		t.Error("a program that cannot start should be an error")
	}
	res, _ = ExecRunner{}.Run(t.Context(), Command{Argv: []string{"sh", "-c", "echo $HERETIX_TEST"}, Env: []string{"HERETIX_TEST=on"}})
	if strings.TrimSpace(res.Output) != "on" {
		t.Errorf("the environment variable did not arrive: %q", res.Output)
	}
}
