//go:build !linux

package cmd

import "errors"

func acquireRemediateLock() (func(), error) {
	return nil, errors.New("heretix-cli remediate runs on Linux hosts (apt or dnf)")
}

func isRoot() bool { return false }
