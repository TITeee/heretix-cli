package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
	"github.com/TITeee/heretix-cli/schedule"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var scheduleCmd = &cobra.Command{
	Use:   "schedule",
	Short: "Report this host to heretix-management every night",
	Long: `Sets up a systemd timer that, every night, collects this host's packages and sends
them to heretix-management. With --apply kev it also applies the OS updates that
fix vulnerabilities known to be exploited, as
"heretix-cli remediate --apply --yes --only kev" does.

Nothing is restarted and the host is never rebooted.`,
}

var scheduleOnCmd = &cobra.Command{
	Use:   "on",
	Short: "Set up the nightly run, or change it",
	Long: `Collects and uploads this host's packages once, to see that the URL and the token
work, and then sets up the nightly run. No update is applied now, with --apply kev
either. When a check fails nothing is set up.

Run it again to change it: the new flags replace the old ones, so give --apply kev
again to keep it. Only the URL and the token are remembered, in
/etc/heretix-cli/schedule.env, readable by root only.

The access token needs the import scope; with --apply kev also scan and remediate
(Settings -> Access Tokens in heretix-management).

Linux hosts with systemd; run as root. --apply kev needs apt or dnf.

heretix-cli must be where only root can change it, since root runs it every night:
  sudo install -m 0755 heretix-cli /usr/local/bin/

Environment variables (used when the corresponding flag is not set):
  HERETIX_MANAGEMENT_URL    heretix-management's URL
  HERETIX_MANAGEMENT_TOKEN  Access token`,
	Example: `  sudo -E /usr/local/bin/heretix-cli schedule on
  sudo -E /usr/local/bin/heretix-cli schedule on --apply kev --time 03:30`,
	Args: cobra.NoArgs,
	Run:  func(cmd *cobra.Command, _ []string) { exitSchedule(cmd, runScheduleOn) },
}

var scheduleStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the nightly run, when it is next and how the last one ended",
	Args:  cobra.NoArgs,
	Run:   func(cmd *cobra.Command, _ []string) { exitSchedule(cmd, runScheduleStatus) },
}

var scheduleOffCmd = &cobra.Command{
	Use:   "off",
	Short: "Remove the nightly run and its access token",
	Args:  cobra.NoArgs,
	Run:   func(cmd *cobra.Command, _ []string) { exitSchedule(cmd, runScheduleOff) },
}

var (
	scheduleTime     string
	scheduleApply    string
	scheduleExclude  []string
	scheduleHostname string
	scheduleURL      string
	scheduleToken    string
)

func init() {
	f := scheduleOnCmd.Flags()
	f.StringVar(&scheduleTime, "time", "02:00", "When to run, HH:MM in the host's time zone; each run starts up to 30 minutes later, at random")
	f.StringVar(&scheduleApply, "apply", "", "Also apply the updates that fix something known to be exploited: --apply kev (beta)")
	f.StringSliceVar(&scheduleExclude, "exclude", nil, "With --apply: not the updates of these source or binary packages (e.g. --exclude linux)")
	f.StringVar(&scheduleHostname, "hostname", "", "The asset's hostname in heretix-management (default: this host's name)")
	f.StringVar(&scheduleURL, "url", "", "heretix-management URL, e.g. https://heretix.example.com (default: $HERETIX_MANAGEMENT_URL)")
	f.StringVar(&scheduleToken, "token", "", "Access token (default: $HERETIX_MANAGEMENT_TOKEN)")
	scheduleCmd.AddCommand(scheduleOnCmd, scheduleStatusCmd, scheduleOffCmd)
	rootCmd.AddCommand(scheduleCmd)
}

func exitSchedule(cmd *cobra.Command, run func(context.Context, scheduleDeps) error) {
	surviveClosedOutput()
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals()...)
	defer stop()
	if err := run(ctx, scheduleDeps{Host: &schedule.Host{Runner: remediate.ExecRunner{}}, Out: termsafe.Writer(os.Stdout), Report: reportHost, Program: scheduledProgram, Flags: cmd.Flags(), Root: isRoot()}); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		os.Exit(2)
	}
}

// scheduleDeps is what the commands need from the machine; tests give them fakes.
type scheduleDeps struct {
	Host *schedule.Host
	Out  io.Writer
	// Report collects this host's packages and uploads them, saying what the host does by itself, and
	// with plan also has them scanned and reads the update plan: everything a night needs.
	Report  func(ctx context.Context, c *management.Client, hostname string, sched *inventory.Schedule, plan bool) error
	Program func() (string, error)
	Flags   *pflag.FlagSet
	Root    bool
}

// scheduledProgram checks that this host can have a schedule, and returns heretix-cli's own path.
func scheduledProgram() (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("heretix-cli schedule runs on Linux hosts with systemd")
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	return schedule.TrustedProgram(self)
}

// installHint adds to the refusal of a program others could replace what to type instead: installing
// it is not enough when the next try is "./heretix-cli" again.
func installHint(err error, flags *pflag.FlagSet) error {
	var u *schedule.UntrustedError
	if !errors.As(err, &u) {
		return err
	}
	if u.Program == schedule.InstallPath {
		return fmt.Errorf("%w.\nLet only root change it, then run this again. To see who can now:\n  ls -ld %s", err, shellWord(u.Path))
	}
	return fmt.Errorf("%w.\nInstall it where only root can change it, and run it from there:\n  sudo install -m 0755 %s %s\n  sudo -E %s schedule on%s",
		err, shellWord(u.Program), schedule.InstallPath, schedule.InstallPath, givenFlags(flags))
}

// givenFlags is the flags of this run as they would be typed again, without the token's value and
// without a URL that carries a password.
func givenFlags(flags *pflag.FlagSet) string {
	var b strings.Builder
	flags.Visit(func(f *pflag.Flag) {
		value := f.Value.String()
		if s, ok := f.Value.(pflag.SliceValue); ok {
			value = strings.Join(s.GetSlice(), ",")
		}
		value = shellWord(value)
		if f.Name == "token" || (f.Name == "url" && strings.Contains(value, "@")) {
			value = "..."
		}
		fmt.Fprintf(&b, " --%s %s", f.Name, value)
	})
	return b.String()
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./:,@%+=-]+$`)

// shellWord quotes s for a shell when it needs it.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func reportHost(ctx context.Context, client *management.Client, hostname string, sched *inventory.Schedule, plan bool) error {
	if _, err := uploadHost(ctx, client, hostname, plan, sched); err != nil {
		return err
	}
	if plan {
		if _, err := client.Plan(ctx, hostname); err != nil {
			return fmt.Errorf("plan: %w%s", err, planHint(err))
		}
	}
	return nil
}

func managementClient(url, token string) *management.Client {
	return &management.Client{HTTP: &http.Client{Timeout: 5 * time.Minute}, BaseURL: url, Token: token, UserAgent: "heretix-cli/" + rootCmd.Version}
}

var errNotRoot = errors.New("run as root: the nightly run is a systemd timer")

func assetName(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	name, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("cannot read this host's name: %w", err)
	}
	return name, nil
}

func runScheduleOn(ctx context.Context, d scheduleDeps) error {
	if scheduleApply != "" && scheduleApply != "kev" {
		return fmt.Errorf("--apply %q: use kev", scheduleApply)
	}
	if !d.Root {
		return errNotRoot
	}
	program, err := d.Program()
	if err != nil {
		return installHint(err, d.Flags)
	}
	cfg := schedule.Config{Time: scheduleTime, ApplyKEV: scheduleApply == "kev", Exclude: scheduleExclude, Hostname: scheduleHostname, Program: program}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if !d.Host.HasSystemd() {
		return errors.New("this host does not run systemd")
	}
	if cfg.ApplyKEV {
		if err := hasPackageManager(); err != nil {
			return err
		}
	}

	url, token := firstNonEmpty(scheduleURL, os.Getenv(schedule.EnvURL)), firstNonEmpty(scheduleToken, os.Getenv(schedule.EnvToken))
	storedURL, storedToken := d.Host.StoredCredentials()
	url = firstNonEmpty(url, storedURL)
	if token == "" && url == storedURL {
		// Never to another server than the one it was given for.
		token = storedToken
	}
	if url == "" {
		return errors.New("no heretix-management URL: set --url or HERETIX_MANAGEMENT_URL")
	}
	if token == "" {
		return errors.New("no access token: set --token or HERETIX_MANAGEMENT_TOKEN (Settings -> Access Tokens, import scope; with --apply also scan and remediate)")
	}
	if _, err := management.ImportURL(url); err != nil {
		return err
	}
	env, err := schedule.Environment(url, token, os.Getenv)
	if err != nil {
		return err
	}
	name, err := assetName(cfg.Hostname)
	if err != nil {
		return err
	}
	warnPlainHTTP(url, "access token")

	fmt.Fprintln(d.Out, "Checking with one upload; no update is applied now...")
	client := managementClient(url, token)
	if err := d.Report(ctx, client, name, &inventory.Schedule{ApplyKEV: cfg.ApplyKEV}, cfg.ApplyKEV); err != nil {
		return notSetUp(d, err)
	}
	if err := d.Host.Install(context.WithoutCancel(ctx), cfg, env); err != nil {
		if !d.Host.Installed() {
			// The upload said that this host reports by itself, which it will not.
			_ = d.Report(ctx, client, name, nil, false)
		}
		return notSetUp(d, err)
	}
	return runScheduleStatus(context.WithoutCancel(ctx), d)
}

func notSetUp(d scheduleDeps, err error) error {
	if d.Host.Installed() {
		return fmt.Errorf("the schedule was not changed: %w", err)
	}
	return fmt.Errorf("nothing was set up: %w", err)
}

func runScheduleStatus(ctx context.Context, d scheduleDeps) error {
	if !d.Host.Installed() {
		fmt.Fprintln(d.Out, "No nightly run is set up on this host (heretix-cli schedule on).")
		return nil
	}
	s, err := d.Host.Status(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(d.Out, "Every night at %s, up to %.0f minutes later:\n", s.Time, schedule.Spread.Minutes())
	fmt.Fprintln(d.Out, "  collect this host's packages and send them to heretix-management")
	if s.ApplyKEV {
		except := ""
		if len(s.Exclude) > 0 {
			except = ", except " + strings.Join(s.Exclude, ", ")
		}
		fmt.Fprintf(d.Out, "  apply the updates that fix known exploited vulnerabilities%s (nothing is restarted)\n", except)
	}
	switch {
	case !s.Active:
		fmt.Fprintf(d.Out, "Next run:  none, the timer is stopped (systemctl enable --now %s.timer)\n", schedule.Unit)
	case s.Next != "":
		fmt.Fprintf(d.Out, "Next run:  %s\n", s.Next)
	}
	switch {
	case s.Running:
		fmt.Fprintln(d.Out, "Last run:  under way")
	case s.LastEnd == "":
		fmt.Fprintln(d.Out, "Last run:  none since this host started")
	case s.LastOK:
		fmt.Fprintf(d.Out, "Last run:  finished, %s\n", s.LastEnd)
	default:
		fmt.Fprintf(d.Out, "Last run:  FAILED (exit %s), %s\n", s.LastExit, s.LastEnd)
	}
	fmt.Fprintf(d.Out, "Output:    journalctl -u %s\n", schedule.Unit)
	return nil
}

func runScheduleOff(ctx context.Context, d scheduleDeps) error {
	if !d.Host.Installed() {
		fmt.Fprintln(d.Out, "No nightly run is set up on this host.")
		return nil
	}
	if !d.Root {
		return errNotRoot
	}
	url, token := d.Host.StoredCredentials()
	hostname := d.Host.StoredHostname()
	if err := d.Host.Remove(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	fmt.Fprintln(d.Out, "Removed the nightly run and its access token from this host.")
	// heretix-management watches for a scheduled host that goes silent: tell it that this one may.
	name, err := assetName(hostname)
	if err == nil {
		if url == "" || token == "" {
			err = errors.New("no URL or token was kept")
		} else {
			fmt.Fprintln(d.Out, "Telling heretix-management...")
			err = d.Report(ctx, managementClient(url, token), name, nil, false)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "Warning: heretix-management still takes this host for a scheduled one, until its packages are uploaded again: %v\n", err)
	}
	return nil
}
