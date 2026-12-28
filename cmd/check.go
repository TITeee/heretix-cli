package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/TITeee/heretix-cli/checker"
	"github.com/TITeee/heretix-cli/report"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
)

// defaultAPIURL matches heretix-api as its README sets it up (docker compose
// with .env.example, both PORT=5000), not its bare-source fallback port.
const defaultAPIURL = "http://localhost:5000"

var checkCmd = &cobra.Command{
	Use:   "check <sbom.json>",
	Short: "Check an SBOM against heretix-api",
	Long:  `Reads a CycloneDX SBOM written by collect and queries heretix-api for known vulnerabilities in its packages.`,
	Args:  cobra.ExactArgs(1),
	RunE:  runCheck,
}

var (
	checkAPIURL      string
	checkAPIKey      string
	checkFormat      string
	checkSeverity    float64
	checkConcurrency int
	checkTimeout     string
	checkVerbose     bool
	checkRuntimeOnly bool
)

func init() {
	checkCmd.Flags().StringVar(&checkAPIURL, "api-url", defaultAPIURL, "Vulnerability API URL")
	checkCmd.Flags().StringVar(&checkAPIKey, "api-key", "", "API key for authentication (or set HERETIX_API_KEY)")
	checkCmd.Flags().StringVar(&checkFormat, "format", "table", "Output format: table / json")
	checkCmd.Flags().Float64Var(&checkSeverity, "severity", 0.0, "Minimum CVSS score threshold")
	checkCmd.Flags().IntVar(&checkConcurrency, "concurrency", checker.DefaultConcurrency, "Concurrent batch searches (heretix-api runs 2 at once by default; more wait and retry)")
	checkCmd.Flags().StringVar(&checkTimeout, "timeout", "30s", "Per-request timeout")
	checkCmd.Flags().BoolVar(&checkVerbose, "verbose", false, "Enable verbose logging")
	checkCmd.Flags().BoolVar(&checkRuntimeOnly, "runtime-only", false, "Report only runtime packages (hide kernel headers and build toolchain findings)")
	rootCmd.AddCommand(checkCmd)
}

func runCheck(cmd *cobra.Command, args []string) error {
	if checkVerbose {
		log.SetFlags(log.Ltime | log.Lshortfile)
	}

	apiKey, err := resolveAPIKey(checkAPIKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	filePath := args[0]
	inv, err := loadSBOM(filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: cannot read %s: %v\n", filePath, err)
		os.Exit(2)
	}

	if err := validReportFormat(checkFormat); err != nil {
		return err
	}
	timeout, err := time.ParseDuration(checkTimeout)
	if err != nil {
		return fmt.Errorf("invalid timeout %q: %w", checkTimeout, err)
	}

	warnPlainHTTP(checkAPIURL, "API key")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	fmt.Fprintf(os.Stderr, "Checking %d packages against %s...\n", len(inv.Packages), checkAPIURL)
	noteInstalledPrograms(inv)

	opts := checker.Options{
		APIURL:      checkAPIURL,
		APIKey:      apiKey,
		Concurrency: checkConcurrency,
		Timeout:     timeout,
		Severity:    checkSeverity,
		Verbose:     checkVerbose,
	}

	result, err := checker.Check(ctx, inv, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: API check failed: %v\n", err)
		fmt.Fprintf(os.Stderr, "Please verify --api-url (%s) is correct and the API is running.\n", checkAPIURL)
		os.Exit(2)
	}
	if len(result.Results) == 0 && len(result.Errors) > 0 {
		explainCheckFailure(result, checkAPIURL)
		os.Exit(2)
	}

	if w := incompleteWarning(result); w != "" {
		fmt.Fprintln(os.Stderr, termsafe.Text(w))
	}
	for _, w := range truncatedWarnings(result) {
		fmt.Fprintln(os.Stderr, termsafe.Text(w))
	}
	for _, w := range coverageWarnings(result) {
		fmt.Fprintln(os.Stderr, termsafe.Text(w))
	}

	reportOpts := report.Options{RuntimeOnly: checkRuntimeOnly}

	switch checkFormat {
	case "json":
		if err := report.PrintJSON(os.Stdout, inv, result, nil, reportOpts); err != nil {
			return fmt.Errorf("write JSON output: %w", err)
		}
	default:
		report.PrintTableWithOptions(os.Stdout, inv, result, filePath, reportOpts)
	}

	// Exit code 1 if vulnerabilities found (for CI/CD). Must respect
	// --runtime-only the same way the table does -- otherwise a build could
	// fail over a kernel-header CVE that --runtime-only was asked to ignore.
	if code := checkExitCode(result, report.HasFindings(inv, result, reportOpts), false); code != 0 {
		os.Exit(code)
	}
	return nil
}
