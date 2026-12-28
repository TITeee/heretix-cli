package cmd

import (
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/TITeee/heretix-cli/container"
	"github.com/TITeee/heretix-cli/detector"
	"github.com/TITeee/heretix-cli/report"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
)

var detectCmd = &cobra.Command{
	Use:   "detect",
	Short: "Run local security checks without vulnerability API",
	Long:  `Runs local security detectors (GlassWorm, Dependency Confusion, Malicious Install, CI/CD Poisoning, Hardcoded Secrets, Lock File Integrity) without calling the vulnerability API.`,
	RunE:  runDetect,
}

var (
	detectScanPath      string
	detectImage         string
	detectPlatform      string
	detectDockerfile    string
	detectFormat        string
	detectVerbose       bool
	detectCheckRegistry bool
)

func init() {
	detectCmd.Flags().StringVar(&detectScanPath, "scan-path", defaultScanPath(), "Filesystem root path to scan")
	detectCmd.Flags().StringVar(&detectImage, "image", "", "Docker image to scan (e.g. nginx:latest)")
	detectCmd.Flags().StringVar(&detectPlatform, "platform", "", "Platform of the image to scan, e.g. linux/amd64 or linux/arm64 (default: the Docker daemon's image as it is, linux/amd64 from a registry)")
	detectCmd.Flags().StringVar(&detectDockerfile, "dockerfile", "", "Dockerfile path: also scan the base image from its FROM instruction")
	detectCmd.Flags().StringVar(&detectFormat, "format", "table", "Output format: table / json")
	detectCmd.Flags().BoolVar(&detectVerbose, "verbose", false, "Enable verbose logging")
	detectCmd.Flags().BoolVar(&detectCheckRegistry, "check-registry", false, "Query npmjs.org to classify unknown scopes (requires network)")
	rootCmd.AddCommand(detectCmd)
}

func runDetect(cmd *cobra.Command, args []string) error {
	if detectVerbose {
		log.SetFlags(log.Ltime | log.Lshortfile)
	}

	if err := validReportFormat(detectFormat); err != nil {
		return err
	}
	if err := validDockerfileFlag(detectImage, detectDockerfile); err != nil {
		return err
	}
	// From here on an error is not about the flags: Execute prints it, once and without the usage.
	cmd.SilenceUsage, cmd.SilenceErrors = true, true

	var findings []detector.Finding
	var failed error

	if detectImage != "" {
		ctx, intr, stop := interruptContext()
		defer stop()

		images, err := imagesToScan(detectImage, detectDockerfile)
		if err != nil {
			return err
		}
		for _, imageRef := range images {
			fmt.Fprintf(os.Stderr, "Loading image %s...\n", termsafe.Text(imageRef))
			rootfs, info, cleanup, err := container.ExtractImageWith(ctx, imageRef, container.Options{Platform: detectPlatform, Verbose: detectVerbose})
			if err != nil {
				return fmt.Errorf("extract image %s: %w", imageRef, err)
			}
			if info.Notice != "" {
				fmt.Fprintf(os.Stderr, "Note: %s\n", info.Notice)
			}
			fmt.Fprintf(os.Stderr, "Scanning image %s%s...\n", termsafe.Text(imageRef), platformSuffix(info.Platform))
			release := intr.onInterrupt(cleanup)
			var f []detector.Finding
			intr.walk(func() { f, err = detector.RunAll(rootfs, detectVerbose, true, detectCheckRegistry) })
			release()
			cleanup()
			findings = append(findings, f...)
			failed = errors.Join(failed, err)
		}
	} else {
		root, err := resolveScanPath(detectScanPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Running local security checks (scan-path: %s)...\n", scanPathLabel(detectScanPath, root))
		findings, failed = detector.RunAll(root, detectVerbose, false, detectCheckRegistry)
	}

	if failed != nil {
		fmt.Fprintln(os.Stderr, termsafe.Text(localChecksWarning(failed)))
	}

	switch detectFormat {
	case "json":
		if err := report.PrintFindingsJSON(os.Stdout, findings); err != nil {
			return fmt.Errorf("write JSON output: %w", err)
		}
	default:
		if len(findings) == 0 && failed == nil {
			fmt.Fprintln(os.Stdout, "No local security findings.")
		} else if len(findings) > 0 {
			report.PrintFindings(os.Stdout, findings)
		}
	}

	if code := detectExitCode(len(findings) > 0, failed); code != 0 {
		os.Exit(code)
	}
	return nil
}
