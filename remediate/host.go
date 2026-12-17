package remediate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Package managers the cli can drive.
const (
	ManagerAPT = "apt"
	ManagerDNF = "dnf"
)

// DetectManager says which package manager the host has: apt (Debian, Ubuntu) when apt-get and
// dpkg-query are there, dnf (RHEL and its rebuilds) when dnf and rpm are. lookPath is exec.LookPath.
func DetectManager(lookPath func(string) (string, error)) (string, error) {
	has := func(names ...string) bool {
		for _, n := range names {
			if _, err := lookPath(n); err != nil {
				return false
			}
		}
		return true
	}
	switch {
	case has("apt-get", "dpkg-query"):
		return ManagerAPT, nil
	case has("dnf", "rpm"):
		return ManagerDNF, nil
	}
	return "", errors.New("no supported package manager on this host (apt-get with dpkg-query, or dnf with rpm)")
}

// A package or version taken from the plan goes into a command only as an argument, but it is
// checked all the same: what dpkg, rpm and apk allow, and nothing that starts with a hyphen.
var safeToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:~-]*$`)

// IsSafeToken reports whether s is a plain package name or version.
func IsSafeToken(s string) bool { return safeToken.MatchString(s) }

// Installed is what the host has of one package.
type Installed struct {
	// Version is the package's own version, "[epoch:]version-release".
	Version string
	// SourceVersion is, on apt, the version of the source package it was built from.
	SourceVersion string
}

// Host is the machine's package manager, as the engine drives it.
type Host struct {
	Runner  Runner
	Manager string
}

// QueryInstalled reads which of the packages are installed, and at which version. A package that
// is not installed is left out of the answer. When a package has several versions installed (a
// kernel), the newest is the one that counts.
func (h *Host) QueryInstalled(ctx context.Context, names []string) (map[string]Installed, error) {
	if len(names) == 0 {
		return map[string]Installed{}, nil
	}
	var cmd Command
	switch h.Manager {
	case ManagerAPT:
		cmd = Command{Argv: append([]string{"dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\t${source:Version}\n"}, names...)}
	case ManagerDNF:
		cmd = Command{Argv: append([]string{"rpm", "-q", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"}, names...)}
	default:
		return nil, fmt.Errorf("package manager %q is not supported", h.Manager)
	}
	res, err := h.Runner.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cmd.Argv[0], err)
	}
	// dpkg-query and rpm exit non-zero when one of the names is not installed, and still print the rest.
	out := map[string]Installed{}
	for _, line := range strings.Split(res.Output, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		switch h.Manager {
		case ManagerAPT:
			if len(f) != 4 || !strings.HasPrefix(strings.TrimSpace(f[1]), "ii") {
				continue
			}
			src := f[3]
			if src == "" {
				src = f[2]
			}
			out[f[0]] = Installed{Version: f[2], SourceVersion: src}
		case ManagerDNF:
			if len(f) != 2 {
				continue
			}
			if old, ok := out[f[0]]; ok && CompareRPM(old.Version, f[1]) >= 0 {
				continue
			}
			out[f[0]] = Installed{Version: f[1], SourceVersion: f[1]}
		}
	}
	return out, nil
}

// older reports whether the installed package is below the version it must reach.
func (h *Host) older(p Installed, fix string) bool {
	if h.Manager == ManagerAPT {
		return CompareDpkg(p.SourceVersion, fix) < 0
	}
	return CompareRPM(p.Version, fix) < 0
}

// SimulateCommand is the command that shows what upgrading the packages would do, changing nothing.
func (h *Host) SimulateCommand(pkgs []string) Command {
	if h.Manager == ManagerAPT {
		return Command{Argv: append([]string{"apt-get", "install", "--only-upgrade", "--simulate"}, pkgs...), Env: aptEnv}
	}
	return Command{Argv: append([]string{"dnf", "check-update"}, pkgs...)}
}

// ApplyCommand is the command that upgrades the packages that are installed and nothing else:
// apt's --only-upgrade never installs a package that is not there, and dnf upgrade never does.
// An existing configuration file is kept, and nothing is restarted.
func (h *Host) ApplyCommand(pkgs []string) Command {
	if h.Manager == ManagerAPT {
		return Command{Argv: append([]string{"apt-get", "install", "--only-upgrade", "-y", "-o", "Dpkg::Options::=--force-confold"}, pkgs...), Env: aptEnv}
	}
	return Command{Argv: append([]string{"dnf", "upgrade", "-y"}, pkgs...)}
}

// UpdateCommand refreshes apt's package lists; dnf does it by itself.
func (h *Host) UpdateCommand() *Command {
	if h.Manager == ManagerAPT {
		return &Command{Argv: []string{"apt-get", "update"}, Env: aptEnv}
	}
	return nil
}

// NEEDRESTART_MODE=l makes Ubuntu's needrestart list the services to restart instead of
// restarting them: this command never restarts anything.
var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "NEEDRESTART_SUSPEND=1"}

// SimulateOK says whether the simulation's exit code is a success: dnf check-update exits 100 when
// there are updates, 0 when there are none, 1 on an error.
func (h *Host) SimulateOK(exit int) bool {
	if h.Manager == ManagerDNF {
		return exit == 0 || exit == 100
	}
	return exit == 0
}

var dnfTransaction = regexp.MustCompile(`(?m)^\s*Transaction ID\s*:\s*(\d+)`)

// TransactionRecord says where the package manager recorded the last change, so it can be undone:
// dnf's transaction id, or apt's history file with the time the run started. Best effort: it
// returns "" when the host does not say.
func (h *Host) TransactionRecord(ctx context.Context, since string) (string, Result) {
	if h.Manager == ManagerAPT {
		return "/var/log/apt/history.log  Start-Date: " + since, Result{}
	}
	res, err := h.Runner.Run(ctx, Command{Argv: []string{"dnf", "history", "info", "last"}})
	if err != nil || res.ExitCode != 0 {
		return "", res
	}
	if m := dnfTransaction.FindStringSubmatch(res.Output); m != nil {
		return fmt.Sprintf("dnf transaction %s   (undo: dnf history undo %s)", m[1], m[1]), res
	}
	return "", res
}

func sortedKeys(m map[string]Installed) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
