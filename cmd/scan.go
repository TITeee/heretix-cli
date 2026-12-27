package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/TITeee/heretix-cli/checker"
	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/container"
	"github.com/TITeee/heretix-cli/detector"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/report"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Collect packages and check vulnerabilities in one step",
	Long:  `Runs collect and check together without an intermediate file.`,
	RunE:  runScan,
}

var (
	scanScanPath      string
	scanSkip          []string
	scanOnly          []string
	scanSkipLocal     bool
	scanLocalChecks   bool
	scanAPIURL        string
	scanAPIKey        string
	scanFormat        string
	scanSeverity      float64
	scanConcurrency   int
	scanTimeout       string
	scanVerbose       bool
	scanImage         string
	scanPlatform      string
	scanDockerfile    string
	scanCheckRegistry bool
	scanRuntimeOnly   bool
	scanRuntime       string
	scanBuildTools    bool
)

func init() {
	// collect flags
	scanCmd.Flags().StringVar(&scanScanPath, "scan-path", defaultScanPath(), "Filesystem root path to scan")
	scanCmd.Flags().StringSliceVar(&scanSkip, "skip", nil, "Sources to skip (e.g. --skip npm,pypi)")
	scanCmd.Flags().StringSliceVar(&scanOnly, "only", nil, "Collect only these sources (e.g. --only windows); cannot be combined with --skip")
	scanCmd.MarkFlagsMutuallyExclusive("only", "skip")
	scanCmd.Flags().BoolVar(&scanLocalChecks, "local-checks", false, "Also run the local security checks (GlassWorm, Dependency Confusion, Malicious Install, CI/CD Poisoning, Lock File Integrity), as detect does")
	// Kept so that existing pipelines do not fail: the checks are off unless --local-checks asks for them.
	scanCmd.Flags().BoolVar(&scanSkipLocal, "skip-local", false, "No longer needed: the local security checks run only with --local-checks")
	_ = scanCmd.Flags().MarkDeprecated("skip-local", "the local security checks run only with --local-checks")
	// check flags
	scanCmd.Flags().StringVar(&scanAPIURL, "api-url", defaultAPIURL, "Vulnerability API URL")
	scanCmd.Flags().StringVar(&scanAPIKey, "api-key", "", "API key for authentication (or set HERETIX_API_KEY)")
	scanCmd.Flags().StringVar(&scanFormat, "format", "table", "Output format: table / json")
	scanCmd.Flags().Float64Var(&scanSeverity, "severity", 0.0, "Minimum CVSS score threshold")
	scanCmd.Flags().IntVar(&scanConcurrency, "concurrency", checker.DefaultConcurrency, "Concurrent batch searches (heretix-api runs 2 at once by default; more wait and retry)")
	scanCmd.Flags().StringVar(&scanTimeout, "timeout", "30s", "Per-request timeout")
	scanCmd.Flags().BoolVar(&scanVerbose, "verbose", false, "Enable verbose logging")
	scanCmd.Flags().StringVar(&scanImage, "image", "", "Docker image to scan (e.g. nginx:latest, registry.example.com/app:v1)")
	scanCmd.Flags().StringVar(&scanPlatform, "platform", "", "Platform of the image to scan, e.g. linux/amd64 or linux/arm64 (default: the Docker daemon's image as it is, linux/amd64 from a registry)")
	scanCmd.Flags().StringVar(&scanDockerfile, "dockerfile", "", "Dockerfile path: also scan the base image from its FROM instruction")
	scanCmd.Flags().BoolVar(&scanCheckRegistry, "check-registry", false, "With --local-checks, query npmjs.org to classify unknown scopes (requires network)")
	scanCmd.Flags().BoolVar(&scanRuntimeOnly, "runtime-only", false, "Report only runtime packages (hide kernel headers and build toolchain findings)")
	scanCmd.Flags().BoolVar(&scanBuildTools, "build-tools", false, buildToolsFlagHelp)
	scanCmd.Flags().StringVar(&scanRuntime, "process-info", "on", runtimeFlagHelp)
	scanCmd.Flags().StringVar(&scanRuntime, "runtime", "on", runtimeFlagHelp)
	_ = scanCmd.Flags().MarkDeprecated("runtime", runtimeDeprecation)
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	if scanVerbose {
		log.SetFlags(log.Ltime | log.Lshortfile)
	}

	apiKey, err := resolveAPIKey(scanAPIKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	timeout, err := time.ParseDuration(scanTimeout)
	if err != nil {
		return fmt.Errorf("invalid timeout %q: %w", scanTimeout, err)
	}

	ctx, intr, stop := interruptContext()
	defer stop()

	var inv *inventory.Inventory
	var localFindings []detector.Finding

	skip, err := collectorSkip(scanOnly, scanSkip)
	if err != nil {
		return err
	}
	if err := validRuntimeMode(scanRuntime); err != nil {
		return err
	}
	if err := useBuildTools(scanBuildTools, scanImage != "" || scanDockerfile != ""); err != nil {
		return err
	}
	if scanCheckRegistry && !scanLocalChecks {
		return fmt.Errorf("--check-registry is a setting of the local checks: add --local-checks")
	}

	warnPlainHTTP(scanAPIURL, "API key")
	if scanImage != "" {
		inv, localFindings, err = collectFromImages(ctx, intr, skip)
	} else {
		defer intr.onInterrupt(collector.CleanupTemporary)()
		intr.walk(func() {
			inv, err = collectFromFilesystem(skip)
			if err == nil && scanLocalChecks && !scanSkipLocal {
				localFindings, _ = detector.RunAll(scanScanPath, scanVerbose, false, scanCheckRegistry)
			}
		})
	}
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Collected %d packages\n", len(inv.Packages))
	noteInstalledPrograms(inv)
	fmt.Fprintf(os.Stderr, "Checking against %s...\n", scanAPIURL)

	opts := checker.Options{
		APIURL:      scanAPIURL,
		APIKey:      apiKey,
		Concurrency: scanConcurrency,
		Timeout:     timeout,
		Severity:    scanSeverity,
		Verbose:     scanVerbose,
	}

	result, err := checker.Check(ctx, inv, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: API check failed: %v\n", err)
		fmt.Fprintf(os.Stderr, "Please verify --api-url (%s) is correct and the API is running.\n", scanAPIURL)
		os.Exit(2)
	}
	if len(result.Results) == 0 && len(result.Errors) > 0 {
		explainCheckFailure(result, scanAPIURL)
		os.Exit(2)
	}

	if failed := failedCollectors(inv); failed != "" {
		fmt.Fprintf(os.Stderr, "Warning: the results are incomplete. Reading %s failed (see above); any findings in those packages are missing, so the exit code is 2.\n", failed)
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

	scanLabel := scanScanPath
	if scanImage != "" {
		scanLabel = scanImage
	}

	reportOpts := report.Options{RuntimeOnly: scanRuntimeOnly}

	switch scanFormat {
	case "json":
		if err := report.PrintJSON(os.Stdout, inv, result, localFindings, reportOpts); err != nil {
			return fmt.Errorf("write JSON output: %w", err)
		}
	default:
		report.PrintTableWithOptions(os.Stdout, inv, result, scanLabel, reportOpts)
		if len(localFindings) > 0 {
			report.PrintFindings(os.Stdout, localFindings)
		}
	}

	// Must respect --runtime-only the same way the table does -- otherwise a
	// build could fail over a kernel-header CVE that --runtime-only was asked
	// to ignore.
	code := checkExitCode(result, report.HasFindings(inv, result, reportOpts), len(localFindings) > 0)
	if len(inv.FailedCollectors) > 0 {
		code = 2
	}
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

func collectFromFilesystem(skip []string) (*inventory.Inventory, error) {
	fmt.Fprintf(os.Stderr, "Scanning packages (scan-path: %s)...\n", scanScanPath)
	describeCollectors(scanOnly, scanSkip)
	inv, err := collector.CollectAll(scanScanPath, skip, scanVerbose, false, nil)
	if err != nil {
		return nil, err
	}
	if err := applyRuntimeFacts(inv, scanScanPath, scanRuntime, scanVerbose); err != nil {
		return nil, err
	}
	return inv, nil
}

func collectFromImages(ctx context.Context, intr *interruptHandler, skip []string) (*inventory.Inventory, []detector.Finding, error) {
	images := []string{scanImage}

	// Phase 3: also scan base image from Dockerfile
	if scanDockerfile != "" {
		baseRef, err := container.ParseFromDirective(scanDockerfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not parse FROM from %s: %v\n", scanDockerfile, err)
		} else if baseRef != "" {
			fmt.Fprintf(os.Stderr, "Dockerfile base image detected: %s\n", termsafe.Text(baseRef))
			images = append(images, baseRef)
		}
	}

	var allPkgs []inventory.Package
	var allFindings []detector.Finding
	var combinedInv *inventory.Inventory

	for _, imageRef := range images {
		fmt.Fprintf(os.Stderr, "Loading image %s...\n", termsafe.Text(imageRef))
		rootfs, info, cleanup, err := container.ExtractImageWith(ctx, imageRef, container.Options{Platform: scanPlatform, Verbose: scanVerbose})
		if err != nil {
			return nil, nil, fmt.Errorf("extract image %s: %w", imageRef, err)
		}
		if info.Notice != "" {
			fmt.Fprintf(os.Stderr, "Note: %s\n", info.Notice)
		}

		fmt.Fprintf(os.Stderr, "Scanning image %s%s...\n", termsafe.Text(imageRef), platformSuffix(info.Platform))
		release := intr.onInterrupt(cleanup)
		var inv *inventory.Inventory
		intr.walk(func() {
			inv, err = collector.CollectAll(rootfs, skip, scanVerbose, true, info.Env)
			if err == nil && scanLocalChecks && !scanSkipLocal {
				if findings, detErr := detector.RunAll(rootfs, scanVerbose, true, scanCheckRegistry); detErr == nil {
					allFindings = append(allFindings, findings...)
				}
			}
		})
		release()
		cleanup()
		if err != nil {
			return nil, nil, fmt.Errorf("collection failed for %s: %w", imageRef, err)
		}

		if combinedInv == nil {
			combinedInv = inv
		} else {
			combinedInv.FailedCollectors = append(combinedInv.FailedCollectors, inv.FailedCollectors...)
		}
		allPkgs = append(allPkgs, inv.Packages...)
	}

	combinedInv.Packages = inventory.Deduplicate(allPkgs)
	combinedInv.Type = "docker_image"
	combinedInv.Hostname = scanImage
	return combinedInv, allFindings, nil
}
