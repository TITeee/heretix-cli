// Package schedule sets a host up to report to heretix-management every night: a systemd timer and
// service that run heretix-cli's ordinary commands, and a private file with the URL and the token.
// Nothing of heretix-cli stays running.
package schedule

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TITeee/heretix-cli/remediate"
)

// Unit is the name of the timer and of the service it starts.
const Unit = "heretix-cli-schedule"

// Spread is the longest a run is put off, at random, so that a fleet does not report all at once.
const Spread = 30 * time.Minute

// Paths of what a schedule consists of, below Host.Root.
const (
	timerPath   = "/etc/systemd/system/" + Unit + ".timer"
	servicePath = "/etc/systemd/system/" + Unit + ".service"
	envPath     = "/etc/heretix-cli/schedule.env"
	sbomPath    = "/run/" + Unit + "/sbom.json"
)

// The variables of the environment file that are heretix-cli's own.
const (
	EnvURL   = "HERETIX_MANAGEMENT_URL"
	EnvToken = "HERETIX_MANAGEMENT_TOKEN"
)

// passedOn are the variables a run needs as much as the check that `schedule on` makes: systemd
// starts a service without the environment of the person who set it up.
var passedOn = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// Config is what a night does.
type Config struct {
	Time     string // "02:00", the host's own time
	ApplyKEV bool
	Exclude  []string
	Hostname string // the asset, when it is not the host's name
	Program  string // heretix-cli, an absolute path
}

var (
	clock    = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
	program  = regexp.MustCompile(`^/[A-Za-z0-9._/+-]+$`)
)

// Validate refuses what cannot be written into a unit file as it is: there a space, a quote, a % or
// a line break would mean something else.
func (c Config) Validate() error {
	if !clock.MatchString(c.Time) {
		return fmt.Errorf("--time %q: use HH:MM, from 00:00 to 23:59", c.Time)
	}
	for _, p := range c.Exclude {
		if !remediate.IsSafeToken(p) {
			return fmt.Errorf("--exclude %q is not a plain package name", p)
		}
	}
	if len(c.Exclude) > 0 && !c.ApplyKEV {
		return errors.New("--exclude is about the updates to apply: use it with --apply kev")
	}
	if c.Hostname != "" && !hostname.MatchString(c.Hostname) {
		return fmt.Errorf("--hostname %q: use letters, digits and . _ : / -", c.Hostname)
	}
	if !program.MatchString(c.Program) || filepath.Clean(c.Program) != c.Program {
		return fmt.Errorf("heretix-cli is at %q: install it at a plain path such as /usr/local/bin/heretix-cli", c.Program)
	}
	return nil
}

func (c Config) commands() []string {
	host := ""
	if c.Hostname != "" {
		host = " --hostname " + c.Hostname
	}
	if !c.ApplyKEV {
		return []string{
			c.Program + " collect --output " + sbomPath,
			c.Program + " upload " + sbomPath + host,
		}
	}
	cmd := c.Program + " remediate --apply --yes --only kev --timeout 2h" + host
	for _, p := range c.Exclude {
		cmd += " --exclude " + p
	}
	return []string{cmd}
}

func (c Config) service() string {
	var b strings.Builder
	fmt.Fprintf(&b, `# Written by "heretix-cli schedule on"; "heretix-cli schedule off" removes it.
[Unit]
Description=Report this host to heretix-management
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
EnvironmentFile=%s
RuntimeDirectory=%s
RuntimeDirectoryMode=0700
`, envPath, Unit)
	for _, cmd := range c.commands() {
		fmt.Fprintf(&b, "ExecStart=%s\n", cmd)
	}
	// mixed: a stop is told to heretix-cli alone, which lets an update under way finish.
	b.WriteString("KillMode=mixed\nTimeoutStopSec=30min\n")
	return b.String()
}

// No Persistent=: a night the host was off is made up for the next night, not at the next boot,
// which would update packages in the middle of the day.
func (c Config) timer() string {
	return fmt.Sprintf(`# Written by "heretix-cli schedule on"; "heretix-cli schedule off" removes it.
[Unit]
Description=Report this host to heretix-management every night

[Timer]
OnCalendar=*-*-* %s:00
RandomizedDelaySec=%d
AccuracySec=1min

[Install]
WantedBy=timers.target
`, c.Time, int(Spread.Seconds()))
}

// Environment is what the runs get: the URL, the token, and the proxy and certificate settings that
// getenv has.
func Environment(url, token string, getenv func(string) string) (map[string]string, error) {
	env := map[string]string{EnvURL: url, EnvToken: token}
	for _, k := range passedOn {
		if v := getenv(k); v != "" {
			env[k] = v
		}
	}
	for k, v := range env {
		if v == "" || strings.TrimSpace(v) != v || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r > '~' || strings.ContainsRune("\"'\\`", r) }) {
			return nil, fmt.Errorf("%s has a character that cannot be kept in %s", k, envPath)
		}
	}
	return env, nil
}

func formatEnv(env map[string]string) string {
	var b strings.Builder
	b.WriteString("# Written by \"heretix-cli schedule on\". Holds an access token: keep it readable by root only.\n")
	for _, k := range append([]string{EnvURL, EnvToken}, passedOn...) {
		if v, ok := env[k]; ok {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	return b.String()
}

// Host is the machine: its files below Root ("" for the real one) and its systemd, by Runner.
type Host struct {
	Root   string
	Runner remediate.Runner
}

func (h *Host) path(p string) string { return filepath.Join("/", h.Root, p) }

// Installed reports whether the host is set up to report by itself. It needs no privileges.
func (h *Host) Installed() bool {
	_, err := os.Lstat(h.path(timerPath))
	return err == nil
}

// StoredCredentials are the URL and token of the present schedule, "" when there are none or they
// may not be read.
func (h *Host) StoredCredentials() (url, token string) {
	data, err := os.ReadFile(h.path(envPath))
	if err != nil {
		return "", ""
	}
	for line := range strings.Lines(string(data)) {
		switch k, v, _ := strings.Cut(strings.TrimSpace(line), "="); k {
		case EnvURL:
			url = v
		case EnvToken:
			token = v
		}
	}
	return url, token
}

// StoredHostname is the --hostname of the present schedule, "" when it has none.
func (h *Host) StoredHostname() string {
	data, err := os.ReadFile(h.path(servicePath))
	if err != nil {
		return ""
	}
	args := strings.Fields(string(data))
	for i, a := range args[:max(0, len(args)-1)] {
		if a == "--hostname" {
			return args[i+1]
		}
	}
	return ""
}

// AppliesKEV reports whether the present schedule also applies updates.
func (h *Host) AppliesKEV() bool {
	data, err := os.ReadFile(h.path(servicePath))
	return err == nil && strings.Contains(string(data), " remediate --apply ")
}

func (h *Host) systemctl(ctx context.Context, args ...string) (string, error) {
	res, err := h.Runner.Run(ctx, remediate.Command{Argv: append([]string{"systemctl"}, args...)})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return res.Output, fmt.Errorf("systemctl %s: exit %d: %s", args[0], res.ExitCode, strings.TrimSpace(res.Output))
	}
	return res.Output, nil
}

// HasSystemd reports whether systemd runs the host, as sd_booted(3) does.
func (h *Host) HasSystemd() bool {
	info, err := os.Lstat(h.path("/run/systemd/system"))
	return err == nil && info.IsDir()
}

// Install writes the schedule and starts its timer, in place of an earlier one. When something
// fails, what was there before is put back.
func (h *Host) Install(ctx context.Context, c Config, env map[string]string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	files := []struct {
		path, text string
		mode       fs.FileMode
	}{
		{envPath, formatEnv(env), 0o600},
		{servicePath, c.service(), 0o644},
		{timerPath, c.timer(), 0o644},
	}
	had := h.Installed()
	before := map[string][]byte{}
	for _, f := range files {
		if data, err := os.ReadFile(h.path(f.path)); err == nil {
			before[f.path] = data
		}
	}
	err := func() error {
		for _, f := range files {
			if err := writeFile(h.path(f.path), f.text, f.mode); err != nil {
				return err
			}
		}
		if _, err := h.systemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
		if _, err := h.systemctl(ctx, "enable", Unit+".timer"); err != nil {
			return err
		}
		// restart, not start: a timer that runs already would keep its old time.
		_, err := h.systemctl(ctx, "restart", Unit+".timer")
		return err
	}()
	if err == nil {
		return nil
	}
	if !had {
		_ = h.Remove(ctx)
		return err
	}
	for _, f := range files {
		if data, ok := before[f.path]; ok {
			_ = writeFile(h.path(f.path), string(data), f.mode)
		}
	}
	_, _ = h.systemctl(ctx, "daemon-reload")
	_, _ = h.systemctl(ctx, "restart", Unit+".timer")
	return err
}

// Remove stops the timer and deletes the schedule, the token included. A run under way goes on.
func (h *Host) Remove(ctx context.Context) error {
	var errs []error
	if h.Installed() {
		if _, err := h.systemctl(ctx, "disable", "--now", Unit+".timer"); err != nil {
			errs = append(errs, err)
		}
	}
	for _, p := range []string{timerPath, servicePath, envPath} {
		if err := os.Remove(h.path(p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	_ = os.Remove(h.path(filepath.Dir(envPath))) // only when nothing else is in it
	if _, err := h.systemctl(ctx, "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// writeFile puts text at path whole or not at all; the file has its mode from the start.
func writeFile(path, text string, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".heretix-cli-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Status is the schedule as systemd has it.
type Status struct {
	Time     string
	ApplyKEV bool
	Exclude  []string
	// Active is false when the timer was stopped or disabled outside heretix-cli.
	Active bool
	Next   string // systemd's words, "" when it does not say
	// Running is true while a run is under way; LastEnd is "" when none ended since the host booted.
	Running  bool
	LastEnd  string
	LastOK   bool
	LastExit string
}

// Status reads the schedule; Installed must be true.
func (h *Host) Status(ctx context.Context) (Status, error) {
	var s Status
	timer, err := os.ReadFile(h.path(timerPath))
	if err != nil {
		return s, err
	}
	for line := range strings.Lines(string(timer)) {
		if t, ok := strings.CutPrefix(strings.TrimSpace(line), "OnCalendar=*-*-* "); ok {
			s.Time = strings.TrimSuffix(t, ":00")
		}
	}
	service, err := os.ReadFile(h.path(servicePath))
	if err != nil {
		return s, err
	}
	for line := range strings.Lines(string(service)) {
		if args := strings.Fields(line); strings.HasPrefix(line, "ExecStart=") && len(args) > 1 && args[1] == "remediate" {
			s.ApplyKEV = true
			for i, a := range args[:len(args)-1] {
				if a == "--exclude" {
					s.Exclude = append(s.Exclude, args[i+1])
				}
			}
		}
	}
	t, err := h.show(ctx, Unit+".timer", "ActiveState", "NextElapseUSecRealtime")
	if err != nil {
		return s, err
	}
	s.Active, s.Next = t["ActiveState"] == "active", t["NextElapseUSecRealtime"]
	r, err := h.show(ctx, Unit+".service", "ActiveState", "Result", "ExecMainStatus", "InactiveEnterTimestamp")
	if err != nil {
		return s, err
	}
	s.Running = r["ActiveState"] == "activating" || r["ActiveState"] == "deactivating"
	s.LastEnd, s.LastOK, s.LastExit = r["InactiveEnterTimestamp"], r["Result"] == "success", r["ExecMainStatus"]
	return s, nil
}

func (h *Host) show(ctx context.Context, unit string, props ...string) (map[string]string, error) {
	out, err := h.systemctl(ctx, "show", unit, "--property="+strings.Join(props, ","))
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for line := range strings.Lines(out) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && v != "n/a" {
			m[k] = v
		}
	}
	return m, nil
}
