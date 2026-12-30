//go:build !windows

package remediate

import "syscall"

// ownGroup puts a command in a process group of its own: Ctrl+C on a terminal, and the hangup
// when it closes, go to the whole foreground group, which would be the package manager too.
func ownGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
