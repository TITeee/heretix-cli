package cmd

import (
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

	var findings []detector.Finding

	if detectImage != "" {
		ctx, intr, stop := interruptContext()
		defer stop()

		images := []string{detectImage}
		if detectDockerfile != "" {
			baseRef, err := container.ParseFromDirective(detectDockerfile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not parse FROM from %s: %v\n", detectDockerfile, err)
			} else if baseRef != "" {
				fmt.Fprintf(os.Stderr, "Dockerfile base image detected: %s\n", termsafe.Text(baseRef))
				images = append(images, baseRef)
			}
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
			intr.walk(func() { f, _ = detector.RunAll(rootfs, detectVerbose, true, detectCheckRegistry) })
			release()
			cleanup()
			findings = append(findings, f...)
		}
	} else {
		fmt.Fprintf(os.Stderr, "Running local security checks (scan-path: %s)...\n", detectScanPath)
		findings, _ = detector.RunAll(detectScanPath, detectVerbose, false, detectCheckRegistry)
	}

	switch detectFormat {
	case "json":
		if err := report.PrintFindingsJSON(os.Stdout, findings); err != nil {
			return fmt.Errorf("write JSON output: %w", err)
		}
	default:
		if len(findings) == 0 {
			fmt.Fprintln(os.Stdout, "No local security findings.")
		} else {
			report.PrintFindings(os.Stdout, findings)
		}
	}

	if len(findings) > 0 {
		os.Exit(1)
	}
	return nil
}
