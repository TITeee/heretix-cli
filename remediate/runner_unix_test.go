//go:build !windows

package remediate

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// started waits for the command to have written its file.
func started(t *testing.T, path string) {
	t.Helper()
	for range 500 {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the command did not start")
}

func TestACommandThatMustFinishOutlivesTheContext(t *testing.T) {
	for _, finish := range []bool{true, false} {
		mark := filepath.Join(t.TempDir(), "started")
		ctx, cancel := context.WithCancel(t.Context())
		go func() { started(t, mark); cancel() }()
		res, err := ExecRunner{}.Run(ctx, Command{Argv: []string{"sh", "-c", `echo x > "$0"; sleep 0.5; exit 7`, mark}, Finish: finish})
		if err != nil {
			t.Fatal(err)
		}
		if finish != (res.ExitCode == 7) {
			t.Errorf("Finish %v: exit %d", finish, res.ExitCode)
		}
	}
}

func TestACommandThatMustFinishIsNotStartedAfterTheStop(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "started")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (ExecRunner{}).Run(ctx, Command{Argv: []string{"touch", mark}, Finish: true}); err == nil {
		t.Error("no error")
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("the command ran")
	}
}

// Ctrl+C on a terminal goes to the whole process group, not to heretix-cli alone.
func TestACommandThatMustFinishHasItsOwnProcessGroup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	done := make(chan error, 1)
	go func() {
		_, err := ExecRunner{}.Run(t.Context(), Command{Argv: []string{"sh", "-c", `echo $$ > "$0"; sleep 0.5`, file}, Finish: true})
		done <- err
	}()
	started(t, file)
	b, _ := os.ReadFile(file)
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if group, err := syscall.Getpgid(pid); err != nil || group != pid {
		t.Errorf("group %d of process %d (err %v); heretix-cli's is %d", group, pid, err, syscall.Getpgrp())
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}
