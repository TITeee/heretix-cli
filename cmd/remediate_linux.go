//go:build linux

package cmd

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const remediateLockPath = "/run/heretix-cli-remediate.lock"

// acquireRemediateLock keeps two runs from working on the host at once. The lock goes with the process.
func acquireRemediateLock() (func(), error) {
	f, err := os.OpenFile(remediateLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock file %s: %w", remediateLockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another heretix-cli remediate is running on this host")
		}
		return nil, fmt.Errorf("lock %s: %w", remediateLockPath, err)
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}

func isRoot() bool { return os.Geteuid() == 0 }
