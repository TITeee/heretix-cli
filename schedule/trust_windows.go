package schedule

import "errors"

// TrustedProgram fails: a schedule is a systemd timer.
func TrustedProgram(string) (string, error) {
	return "", errors.New("heretix-cli schedule runs on Linux hosts with systemd")
}
