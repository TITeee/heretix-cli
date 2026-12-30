package cmd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/management"
	"github.com/TITeee/heretix-cli/remediate"
	"github.com/TITeee/heretix-cli/sbom"
	"github.com/TITeee/heretix-cli/schedule"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
)

var remediateCmd = &cobra.Command{
	Use:   "remediate",
	Short: "Apply the OS updates heretix-management plans for this host",
	Long: `Reads this host's OS-update plan from heretix-management and, with --apply,
upgrades the packages it names, checks the result against the fixed versions,
and tells heretix-management, which then closes the alerts the update fixed.

Without --apply nothing changes: the plan is shown as this host sees it, and the
package manager is asked what it would do (apt-get --simulate, dnf check-update).

What is received is data (package names and the versions to reach), never a
command: the commands are built here, run without a shell, and only upgrade
packages that are already installed. Nothing is restarted and the host is never
rebooted: what to restart is listed at the end. Every command and its output is
kept in a log (default /var/log/heretix-cli).

Linux hosts with apt (Debian, Ubuntu) or dnf (RHEL, AlmaLinux, Rocky Linux,
Oracle Linux); run as root. Container images, network appliances and Windows
are not updated this way.

Needs an access token with the remediate scope, and, unless --no-refresh, the
import and scan scopes (Settings -> Access Tokens in heretix-management).

Exit status: 0 nothing to do or all fixed (a check run is always 0), 1 an applied
update is not fixed or failed, 2 an error.

Environment variables (used when the corresponding flag is not set):
  HERETIX_MANAGEMENT_URL    heretix-management's URL
  HERETIX_MANAGEMENT_TOKEN  Access token`,
	Args: cobra.NoArgs,
	Run:  runRemediate,
}

var (
	remediateApply       bool
	remediateYes         bool
	remediateOnly        string
	remediateMinSeverity string
	remediatePackages    []string
	remediateExclude     []string
	remediateNoRefresh   bool
	remediateHostname    string
	remediateURL         string
	remediateToken       string
	remediateJSON        bool
	remediateTimeout     string
	remediateLogDir      string
	remediateKeepLogs    int
	remediateNoLog       bool
)

func init() {
	f := remediateCmd.Flags()
	f.BoolVar(&remediateApply, "apply", false, "Apply the updates (without it nothing changes)")
	f.BoolVar(&remediateYes, "yes", false, "Do not ask before applying (needed without a terminal)")
	f.StringVar(&remediateOnly, "only", "", `Only the updates that fix something known to be exploited: --only kev`)
	f.StringVar(&remediateMinSeverity, "min-severity", "", "Only updates whose worst finding is at least this severe: critical, high, medium or low")
	f.StringSliceVar(&remediatePackages, "package", nil, "Only the updates of these source or binary packages")
	f.StringSliceVar(&remediateExclude, "exclude", nil, "Not the updates of these source or binary packages (e.g. --exclude linux)")
	f.BoolVar(&remediateNoRefresh, "no-refresh", false, "Do not upload this host's packages and scan first: use heretix-management's last scan")
	f.StringVar(&remediateHostname, "hostname", "", "The asset's hostname in heretix-management (default: this host's name)")
	f.StringVar(&remediateURL, "url", "", "heretix-management URL, e.g. https://heretix.example.com (default: $HERETIX_MANAGEMENT_URL)")
	f.StringVar(&remediateToken, "token", "", "Access token (default: $HERETIX_MANAGEMENT_TOKEN)")
	f.BoolVar(&remediateJSON, "json", false, "Print the result as JSON on standard output (the report goes to standard error)")
	f.StringVar(&remediateTimeout, "timeout", "30m", "Time allowed for the run; an update that has started is always finished")
	f.StringVar(&remediateLogDir, "log-dir", remediate.DefaultLogDir, "Where the log of the run is kept")
	f.IntVar(&remediateKeepLogs, "keep-logs", remediate.DefaultKeepLogs, "How many runs' logs to keep")
	f.BoolVar(&remediateNoLog, "no-log", false, "Keep no log (only without --apply)")
	rootCmd.AddCommand(remediateCmd)
}

func runRemediate(cmd *cobra.Command, args []string) {
	fail := func(format string, a ...any) {
		fmt.Fprintf(stderr, "Error: "+format+"\n", a...)
		os.Exit(2)
	}
	if runtime.GOOS != "linux" {
		fail("heretix-cli remediate runs on Linux hosts (apt or dnf)")
	}
	if remediateOnly != "" && remediateOnly != "kev" {
		fail("--only %q: use kev", remediateOnly)
	}
	if remediateMinSeverity != "" && !remediate.ValidSeverity(remediateMinSeverity) {
		fail("--min-severity %q: use critical, high, medium or low", remediateMinSeverity)
	}
	if remediateNoLog && remediateApply {
		fail("--no-log cannot be used with --apply: an update is always logged")
	}
	if remediateKeepLogs < 1 {
		fail("--keep-logs must be at least 1")
	}
	baseURL := firstNonEmpty(remediateURL, os.Getenv("HERETIX_MANAGEMENT_URL"))
	if baseURL == "" {
		fail("no heretix-management URL: set --url or HERETIX_MANAGEMENT_URL")
	}
	token := firstNonEmpty(remediateToken, os.Getenv("HERETIX_MANAGEMENT_TOKEN"))
	if token == "" {
		fail("no access token: set --token or HERETIX_MANAGEMENT_TOKEN (Settings -> Access Tokens, remediate scope)")
	}
	if _, err := management.PlanURL(baseURL, "x"); err != nil {
		fail("%v", err)
	}
	timeout, err := time.ParseDuration(remediateTimeout)
	if err != nil {
		fail("invalid --timeout %q: %v", remediateTimeout, err)
	}
	if !isRoot() {
		fail("run as root: the package manager needs it")
	}
	manager, err := remediate.DetectManager(exec.LookPath)
	if err != nil {
		fail("%v", err)
	}
	release, err := acquireRemediateLock()
	if err != nil {
		fail("%v", err)
	}
	defer release()

	hostname := remediateHostname
	if hostname == "" {
		if hostname, err = os.Hostname(); err != nil {
			fail("cannot read this host's name: %v", err)
		}
	}
	warnPlainHTTP(baseURL, "access token")
	interactive := stdinIsTerminal()
	if remediateApply && !remediateYes && !interactive {
		fail("--apply needs --yes when there is no terminal to ask on")
	}

	surviveClosedOutput()
	ctx, cancel := signal.NotifyContext(context.Background(), stopSignals()...)
	defer cancel()
	ctx, cancelTimeout := context.WithTimeout(ctx, timeout)
	defer cancelTimeout()

	client := &management.Client{
		HTTP:      &http.Client{Timeout: 5 * time.Minute},
		BaseURL:   baseURL,
		Token:     token,
		UserAgent: "heretix-cli/" + rootCmd.Version,
	}
	out, screen := termsafe.Writer(os.Stdout), os.Stdout
	if remediateJSON {
		out, screen = stderr, os.Stderr
	}
	cfg := remediateConfig{
		Apply: remediateApply, Yes: remediateYes, NoRefresh: remediateNoRefresh, JSON: remediateJSON, Hostname: hostname,
		Filter: remediate.Filter{OnlyKEV: remediateOnly == "kev", MinSeverity: strings.ToLower(remediateMinSeverity), Packages: remediatePackages, Exclude: remediateExclude},
		LogDir: remediateLogDir, KeepLogs: remediateKeepLogs, NoLog: remediateNoLog, CLIVer: rootCmd.Version,
	}
	deps := remediateDeps{
		Client: client, Runner: remediate.ExecRunner{}, Manager: manager, Stdout: out, Secrets: []string{token},
		Refresh: func(ctx context.Context) (*management.ScanResult, error) { return refreshHost(ctx, client, hostname) },
		OldCode: collector.RunningOldCode,
	}
	if isTerminal(screen) && os.Getenv("TERM") != "dumb" {
		deps.Live = screen
	}
	if interactive {
		deps.Ask = func(n int) bool { return askYesNo(fmt.Sprintf("Apply %d update(s) to this host?", n)) }
	}
	code, err := runRemediation(ctx, cfg, deps)
	if err != nil {
		fail("%v", err)
	}
	os.Exit(code)
}

// refreshHost collects this host's packages, uploads them and has heretix-management scan them, so
// the plan is made from what the host has now.
func refreshHost(ctx context.Context, client *management.Client, hostname string) (*management.ScanResult, error) {
	return uploadHost(ctx, client, hostname, true, hostSchedule())
}

// hostSchedule is what this host is set up to do by itself (heretix-cli schedule), nil for nothing.
func hostSchedule() *inventory.Schedule {
	h := &schedule.Host{}
	if !h.Installed() {
		return nil
	}
	return &inventory.Schedule{ApplyKEV: h.AppliesKEV()}
}

func hasPackageManager() error {
	_, err := remediate.DetectManager(exec.LookPath)
	return err
}

// uploadHost collects this host's packages and uploads them, and with scan has them scanned at
// once. sched is what the SBOM says about the host (inventory.Inventory.Schedule).
func uploadHost(ctx context.Context, client *management.Client, hostname string, scan bool, sched *inventory.Schedule) (*management.ScanResult, error) {
	const scanPath = "/"
	inv, err := unlessDone(ctx, func() (*inventory.Inventory, error) { return collectHost(scanPath) })
	if err != nil {
		return nil, err
	}
	inv.Schedule = sched
	bom := sbom.GenerateCycloneDX(inv, sbom.Generator{Name: "heretix-cli", Version: sbomVersion(), Lifecycle: inferLifecycle(scanPath, false)})
	var buf strings.Builder
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	if err := enc.Encode(bom); err != nil {
		return nil, fmt.Errorf("encode the SBOM: %w", err)
	}
	fmt.Fprintf(stderr, "  collected %d packages, uploading...\n", len(inv.Packages))
	asset, err := client.Upload(ctx, []byte(buf.String()), management.ImportOptions{Hostname: hostname, Scan: scan})
	if err != nil {
		return nil, fmt.Errorf("upload failed: %w%s", err, uploadHint(err))
	}
	return asset.Scan, nil
}

func collectHost(scanPath string) (*inventory.Inventory, error) {
	// The run reports in its own words: the collectors' line for each of them is left out.
	collector.Progress = io.Discard
	defer func(w io.Writer) { collector.Progress = w }(collector.Progress)
	inv, err := collector.CollectAll(scanPath, nil, false, false, nil)
	if err != nil {
		return nil, fmt.Errorf("collection failed: %w", err)
	}
	// Uploaded, it would replace the inventory of this host with one that lacks a source.
	if failed := failedCollectors(inv); failed != "" {
		return nil, fmt.Errorf("collection failed: %s could not be read, so nothing was uploaded", failed)
	}
	if err := applyRuntimeFacts(inv, scanPath, "on", false); err != nil {
		return nil, err
	}
	return inv, nil
}

// unlessDone runs f, which does not watch a context, and stops waiting for it when ctx
// ends: a run past its --timeout, or told to stop, must not go on holding the lock. f is
// left behind, for the end of the process to stop.
func unlessDone[T any](ctx context.Context, f func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		value, err := f()
		done <- result{value, err}
	}()
	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		var none T
		return none, fmt.Errorf("collection stopped before it finished: %w", ctx.Err())
	}
}

func stdinIsTerminal() bool { return isTerminal(os.Stdin) }

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func askYesNo(question string) bool {
	fmt.Fprintf(stderr, "%s [y/N] ", question)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}
