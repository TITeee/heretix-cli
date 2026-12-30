//go:build !windows

package schedule

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// debianStaff is the group that may write below /usr/local on Debian, by its policy.
const debianStaff = 50

// TrustedProgram resolves path and refuses it when somebody other than root could replace the
// program: root is going to run it every night.
func TrustedProgram(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return real, trusted(real, 0)
}

func trusted(path string, owner uint32) error {
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("cannot tell who owns %s", p)
		}
		mode := info.Mode().Perm()
		if st.Uid != owner || mode&0o002 != 0 || (mode&0o020 != 0 && st.Gid != 0 && st.Gid != debianStaff) {
			return fmt.Errorf("%s can be changed by users other than root, and root would run %s every night: install heretix-cli with \"sudo install -m 0755 heretix-cli /usr/local/bin/\"", p, path)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
