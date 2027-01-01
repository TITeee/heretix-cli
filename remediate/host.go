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
// checked all the same: what dpkg, rpm and apk allow, and nothing that starts
// with a hyphen, or ends with one: "apt-get install name-" removes the package.
var safeToken = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.+_:~-]*[A-Za-z0-9.+_:~])?$`)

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
// kernel), the newest is the one that counts; when it is there for several architectures, the one
// furthest behind, since each of them has to reach the fix.
func (h *Host) QueryInstalled(ctx context.Context, names []string) (map[string]Installed, error) {
	if len(names) == 0 {
		return map[string]Installed{}, nil
	}
	var cmd Command
	switch h.Manager {
	case ManagerAPT:
		cmd = Command{Argv: append([]string{"dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\t${source:Version}\n"}, names...)}
	case ManagerDNF:
		cmd = Command{Argv: append([]string{"rpm", "-q", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"}, names...)}
	default:
		return nil, fmt.Errorf("package manager %q is not supported", h.Manager)
	}
	res, err := h.Runner.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cmd.Argv[0], err)
	}
	// dpkg-query and rpm exit non-zero when one of the names is not installed, and still print the rest.
	out := map[string]Installed{}
	newest := map[string]map[string]string{} // rpm: name, architecture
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
			if len(f) != 3 {
				continue
			}
			if newest[f[0]] == nil {
				newest[f[0]] = map[string]string{}
			}
			if old, ok := newest[f[0]][f[2]]; !ok || CompareRPM(f[1], old) > 0 {
				newest[f[0]][f[2]] = f[1]
			}
		}
	}
	for name, byArch := range newest {
		for _, v := range byArch {
			if have, ok := out[name]; !ok || CompareRPM(v, have.Version) < 0 {
				out[name] = Installed{Version: v, SourceVersion: v}
			}
		}
	}
	return out, nil
}

// older reports whether the installed package is below the version it must reach.
func (h *Host) older(p Installed, fix string) bool {
	if h.Manager == ManagerAPT {
		return CompareDpkg(p.SourceVersion, fix) < 0
	}
	return CompareRPMFix(p.Version, fix) < 0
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
// An existing configuration file is kept, and nothing is restarted. Once started it is not stopped.
func (h *Host) ApplyCommand(pkgs []string) Command {
	if h.Manager == ManagerAPT {
		return Command{Argv: append([]string{"apt-get", "install", "--only-upgrade", "-y", "-o", "Dpkg::Options::=--force-confold"}, pkgs...), Env: aptEnv, Finish: true}
	}
	return Command{Argv: append([]string{"dnf", "upgrade", "-y", "--setopt=exit_on_lock=True"}, pkgs...), Finish: true}
}

// aptLock is apt's line for a lock it did not get. The path is not translated, the words are; with
// an error number, only 11 (EAGAIN) says another process has it.
var aptLock = regexp.MustCompile(`(?m)^E: (.*/(?:dpkg/lock-frontend|dpkg/lock|lists/lock|archives/lock)\b.*)$`)
var errnoOf = regexp.MustCompile(`\((\d+): `)

// LockedOut says whether a command changed nothing because another package manager was at work on
// the host, and by what apt says holds the lock. dnf exits 200 for it when told not to wait by
// itself (exit_on_lock; dnf 5 has no such option and waits). apt's own DPkg::Lock::Timeout is not
// used: it does not cover the package lists, and a wait inside apt cannot be stopped.
func (h *Host) LockedOut(res Result) (holder string, locked bool) {
	if h.Manager == ManagerDNF {
		return "", res.ExitCode == 200
	}
	if res.ExitCode != 100 {
		return "", false
	}
	m := aptLock.FindStringSubmatch(res.Output)
	if m == nil {
		return "", false
	}
	if n := errnoOf.FindStringSubmatch(m[1]); n != nil && n[1] != "11" {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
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

// untranslatedEnv is for a command whose labels are read: dnf translates them ("Transaction ID" is
// not there to find on a host set to Japanese). LANGUAGE too, which dnf, written in Python, reads
// before LC_ALL.
var untranslatedEnv = []string{"LC_ALL=C", "LANGUAGE=C"}

var dnfTransaction = regexp.MustCompile(`(?m)^\s*Transaction ID\s*:\s*(\d+)`)

// TransactionRecord says where the package manager recorded the last change, so it can be undone:
// dnf's transaction id, or apt's history file with the time the run started. Best effort: the
// record is "" when the host does not say. id is dnf's transaction id, "" on apt.
func (h *Host) TransactionRecord(ctx context.Context, since string) (record, id string, res Result) {
	if h.Manager == ManagerAPT {
		return "/var/log/apt/history.log  Start-Date: " + since, "", Result{}
	}
	res, err := h.Runner.Run(ctx, Command{Argv: []string{"dnf", "history", "info", "last"}, Env: untranslatedEnv})
	if err != nil || res.ExitCode != 0 {
		return "", "", res
	}
	if m := dnfTransaction.FindStringSubmatch(res.Output); m != nil {
		return fmt.Sprintf("dnf transaction %s   (undo: dnf history undo %s)", m[1], m[1]), m[1], res
	}
	return "", "", res
}

// AvailableCommand lists every version of the packages the configured repositories offer, without
// changing anything: whether the version installed now is among them says whether an update can be
// rolled back by the package manager. Ubuntu's archive, for one, keeps only a release's first
// version and its newest update, so a version in between is gone once a newer one is out.
func (h *Host) AvailableCommand(pkgs []string) Command {
	if h.Manager == ManagerAPT {
		return Command{Argv: append([]string{"apt-cache", "madison"}, pkgs...), Env: aptEnv}
	}
	return Command{Argv: append([]string{"dnf", "-q", "repoquery", "--showduplicates", "--qf", "%{name}\t%{epoch}:%{version}-%{release}"}, pkgs...)}
}

// ParseAvailable reads AvailableCommand's output: for each package, the versions on offer.
func (h *Host) ParseAvailable(output string) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(name, version string) {
		name, version = strings.TrimSpace(name), strings.TrimSpace(version)
		if name == "" || version == "" {
			return
		}
		if out[name] == nil {
			out[name] = map[string]bool{}
		}
		out[name][version] = true
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if h.Manager == ManagerAPT {
			// "   libc6 | 2.39-0ubuntu8.13 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages"
			if f := strings.Split(line, "|"); len(f) == 3 {
				add(f[0], f[1])
			}
			continue
		}
		if f := strings.Split(line, "\t"); len(f) == 2 {
			add(f[0], f[1])
		}
	}
	return out
}

// RollbackCommand is the command that puts the packages back at the versions they had: dnf's own
// undo of the transaction, or apt installing each package at its old version. It is written down
// for the person, never run by heretix-cli.
func (h *Host) RollbackCommand(before map[string]string, txID string) string {
	if h.Manager == ManagerDNF {
		if txID == "" {
			return ""
		}
		return "dnf history undo " + txID
	}
	parts := []string{"apt-get", "install", "--allow-downgrades", "-o", "Dpkg::Options::=--force-confold"}
	for _, name := range sortedNames(before) {
		parts = append(parts, name+"="+before[name])
	}
	return strings.Join(parts, " ")
}

func sortedNames(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeys(m map[string]Installed) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
