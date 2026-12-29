package cmd

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/TITeee/heretix-cli/checker"
	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
)

// version is set via -ldflags "-X github.com/TITeee/heretix-cli/cmd.version=..."
// at build time (see .goreleaser.yaml); a local `go build`/`go run` leaves it
// at "dev" since no linker flag is passed.
var version = "dev"

// stderr is where every command writes its messages. They hold text that others chose (a
// server's answer, a file's name), so nothing in this package writes to os.Stderr itself.
var stderr = termsafe.Writer(os.Stderr)

var rootCmd = &cobra.Command{
	Use:     "heretix-cli",
	Version: version,
	Short:   "CLI vulnerability scanner for OS and OSS packages",
	Long: `heretix-cli scans installed software (RPM, PyPI, npm) on Linux servers,
exports a detection list as JSON, and queries a vulnerability API
to find known vulnerabilities.`,
}

// Execute runs the root command.
func Execute() {
	// What collectors log names the files they read, and those names are not ours.
	log.SetOutput(stderr)
	collector.Progress = stderr
	rootCmd.SetErr(stderr)
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(stderr, err)
		os.Exit(2)
	}
}

// resolveAPIKey returns the API key from the flag, else HERETIX_API_KEY.
// heretix-api rejects every request without a key, so check/scan call this
// before any work: a missing key then fails at once instead of after a
// collection that can take minutes.
func resolveAPIKey(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if k := os.Getenv("HERETIX_API_KEY"); k != "" {
		return k, nil
	}
	return "", fmt.Errorf("no API key: set --api-key or HERETIX_API_KEY (heretix-api rejects requests without one)")
}

// incompleteWarning describes a check that lost batches even after retries,
// or "" when every package was checked.
func incompleteWarning(r *checker.CheckResult) string {
	if len(r.Errors) == 0 {
		return ""
	}
	return fmt.Sprintf("Warning: the results are incomplete. %d of %d packages could not be checked "+
		"because their batch searches failed even after retries (see Errors below); "+
		"any findings in them are missing, so the exit code is 2.", r.Unchecked, r.Queried)
}

// truncatedWarnings describes each package heretix-api returned only part of,
// keeping its most severe findings, so the report is not read as the full list.
func truncatedWarnings(r *checker.CheckResult) []string {
	var out []string
	for _, p := range r.Results {
		if !p.Truncated {
			continue
		}
		// Not len(p.Vulnerabilities): --severity may have filtered those since.
		out = append(out, fmt.Sprintf("Warning: %s %s matched %d vulnerabilities, more than heretix-api returns for one package; "+
			"only the most severe are reported.", p.Package, p.Version, p.Total))
	}
	return out
}

// coverageWarnings names what heretix-api could not judge: no findings for it
// does not mean no vulnerabilities. The exit code does not change, as a host
// can hold such a product for good.
func coverageWarnings(r *checker.CheckResult) []string {
	var out []string
	for _, u := range r.Coverage.UnknownBuild {
		out = append(out, fmt.Sprintf("Warning: %s %s could not be checked: %s", u.Package, u.Version, u.Reason))
	}
	for _, n := range r.Coverage.NoData {
		noun := "packages"
		if n.Packages == 1 {
			noun = "package"
		}
		out = append(out, fmt.Sprintf("Warning: %d %s %s could not be checked: heretix-api has no data loaded for that ecosystem.", n.Packages, n.Ecosystem, noun))
	}
	return out
}

// checkExitCode is the exit code of check and scan: 2 when part of the check
// failed (the results can't be trusted to be complete, whatever they show),
// else 1 when there is anything to report, else 0.
func checkExitCode(r *checker.CheckResult, hasFindings, hasLocalFindings bool) int {
	switch {
	case len(r.Errors) > 0:
		return 2
	case hasFindings || hasLocalFindings:
		return 1
	}
	return 0
}

// detectExitCode is the exit code of detect: 2 when a check failed, whatever the
// others found, else 1 when there is anything to report, else 0.
func detectExitCode(hasFindings bool, failed error) int {
	switch {
	case failed != nil:
		return 2
	case hasFindings:
		return 1
	}
	return 0
}

// localChecksWarning says which local security checks failed.
func localChecksWarning(failed error) string {
	return fmt.Sprintf("Warning: the results are incomplete. A local security check failed, and what it would have found is missing, so the exit code is 2: %s",
		strings.ReplaceAll(failed.Error(), "\n", "; "))
}

// explainCheckFailure prints a check that produced no results and why, with
// the likeliest fix: a wrong key, a rate-limited API, a partial failure, or a
// wrong or stopped API.
func explainCheckFailure(r *checker.CheckResult, apiURL string) {
	for _, e := range r.Errors {
		fmt.Fprintf(stderr, "Error: %s\n", termsafe.Text(e))
	}
	switch {
	case isAuthError(r.Errors):
		fmt.Fprintln(stderr, "Authentication failed: please set --api-key or HERETIX_API_KEY.")
	case r.Unchecked < r.Queried:
		// Some batches got through, so the API is up and the URL is right.
		fmt.Fprintln(stderr, incompleteWarning(r))
	case isRateLimited(r.Errors):
		fmt.Fprintln(stderr, "heretix-api kept refusing the batch searches (429) even after retries: other clients may be using it. "+
			"Try again later, or raise BATCH_SEARCH_MAX_CONCURRENT / RATE_LIMIT_BATCH_MAX on heretix-api.")
	default:
		fmt.Fprintf(stderr, "Please verify --api-url (%s) is correct and the API is running.\n", apiURL)
	}
}

// isRateLimited reports whether any error message indicates a 429 response.
func isRateLimited(errs []string) bool {
	for _, e := range errs {
		if strings.Contains(e, "API returned 429") {
			return true
		}
	}
	return false
}

// isAuthError reports whether any error message indicates a 401 response.
func isAuthError(errs []string) bool {
	for _, e := range errs {
		if strings.Contains(e, "401") {
			return true
		}
	}
	return false
}

// noteInstalledPrograms says that the programs of a Windows Server are in the
// inventory but take no part in the check, so that no finding for one is not
// read as "safe".
func noteInstalledPrograms(inv *inventory.Inventory) {
	switch n := len(inv.Programs); n {
	case 0:
	case 1:
		fmt.Fprintln(stderr, "1 installed program listed, not checked for vulnerabilities")
	default:
		fmt.Fprintf(stderr, "%d installed programs listed, not checked for vulnerabilities\n", n)
	}
}
