package remediate

import "syscall"

// ownGroup asks for nothing special: remediate runs on Linux only.
func ownGroup() *syscall.SysProcAttr { return nil }
