package schedule

import "fmt"

// InstallPath is where the documentation installs heretix-cli.
const InstallPath = "/usr/local/bin/heretix-cli"

// UntrustedError is a program that users other than root could replace.
type UntrustedError struct {
	Program string
	// Path is what they can change: the program itself or a directory above it.
	Path string
}

func (e *UntrustedError) Error() string {
	return fmt.Sprintf("%s can be changed by users other than root, and root would run %s every night", e.Path, e.Program)
}
