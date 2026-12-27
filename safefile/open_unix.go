//go:build unix

package safefile

import "syscall"

// Opening a named pipe waits for a writer, for good if none comes. Regular files
// are read the same with or without it.
const openFlags = syscall.O_NONBLOCK
