// Package remediate applies the OS updates of a heretix-management plan to the host it runs on:
// it validates what the plan asks for against what is installed, runs the package manager,
// checks the result against the fixed versions, and keeps a log of every command. The plan is
// data (package names and versions); every command is built here, and none goes through a shell.
package remediate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// Command is one program to run: its arguments, as a list (no shell reads them), and the
// environment variables to set on top of the process's own.
type Command struct {
	Argv []string
	Env  []string // KEY=VALUE
	// Finish is set for a command that changes the host: once started it is left to end by itself,
	// whatever becomes of the run. A package manager killed halfway leaves packages half installed.
	Finish bool
}

// Result is what a command did. Output is its standard output and error together, as they came.
type Result struct {
	ExitCode int
	Output   string
	// Cut is how many bytes of the middle of the output were left out (see MaxOutput).
	Cut      int
	Duration time.Duration
}

// Runner runs commands; the host's is ExecRunner, a test's is a fake.
type Runner interface {
	Run(ctx context.Context, cmd Command) (Result, error)
}

// MaxOutput is the most of one command's output that is kept: the first and the last half of it.
const MaxOutput = 1 << 20

// ExecRunner runs a command on the host with os/exec, with no shell.
type ExecRunner struct{}

// ownSecrets are heretix-cli's own credentials, which no package manager needs. The rest of the
// environment stays, credentials included: a dnf repository can take its own from a variable.
var ownSecrets = []string{"HERETIX_MANAGEMENT_TOKEN", "HERETIX_API_KEY"}

func withoutOwnSecrets(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(ownSecrets, name)
	})
}

// Run runs cmd. A command that cannot start (not found, not allowed) is an error; one that runs
// and fails is a Result with its exit code.
func (ExecRunner) Run(ctx context.Context, cmd Command) (Result, error) {
	if len(cmd.Argv) == 0 {
		return Result{}, errors.New("empty command")
	}
	if cmd.Finish {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		ctx = context.WithoutCancel(ctx)
	}
	c := exec.CommandContext(ctx, cmd.Argv[0], cmd.Argv[1:]...)
	if cmd.Finish {
		c.SysProcAttr = ownGroup()
	}
	c.Env = append(withoutOwnSecrets(os.Environ()), cmd.Env...)
	out := &cappedBuffer{limit: MaxOutput}
	c.Stdout, c.Stderr = out, out
	start := time.Now()
	err := c.Run()
	res := Result{Output: out.String(), Cut: out.cut(), Duration: time.Since(start)}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
	default:
		return res, err
	}
	return res, nil
}

// cappedBuffer keeps the first half and the last half of what is written, up to limit bytes in all,
// so a command that prints a great deal cannot fill the log or the memory.
type cappedBuffer struct {
	mu      sync.Mutex
	limit   int
	head    bytes.Buffer
	tail    []byte // the last limit/2 bytes
	written int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.written += len(p)
	half := b.limit / 2
	rest := p
	if room := half - b.head.Len(); room > 0 {
		n := min(room, len(rest))
		b.head.Write(rest[:n])
		rest = rest[n:]
	}
	if len(rest) > 0 {
		b.tail = append(b.tail, rest...)
		if len(b.tail) > half {
			b.tail = b.tail[len(b.tail)-half:]
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) cut() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return max(0, b.written-b.head.Len()-len(b.tail))
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.head.String() + string(b.tail)
}
