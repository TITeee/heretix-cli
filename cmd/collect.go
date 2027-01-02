package cmd

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/container"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/sbom"
	"github.com/TITeee/heretix-cli/termsafe"
	"github.com/spf13/cobra"
)

func defaultScanPath() string {
	if runtime.GOOS == "windows" {
		if drive := os.Getenv("SystemDrive"); drive != "" {
			return drive + "\\"
		}
		return `C:\`
	}
	return "/"
}

var collectCmd = &cobra.Command{
	Use:   "collect",
	Short: "Scan and collect installed packages to a CycloneDX SBOM",
	Long:  `Scans the system for installed packages and writes them as a CycloneDX SBOM (default) or the deprecated heretix inventory JSON format.`,
	RunE:  runCollect,
}

var (
	collectOutput     string
	collectScanPath   string
	collectSkip       []string
	collectOnly       []string
	collectVerbose    bool
	collectImage      string
	collectPlatform   string
	collectDockerfile string
	collectFormat     string
	collectName       string
	collectLifecycle  string
	collectAuthor     string
	collectRuntime    string
	collectBuildTools bool

	collectCheckRebuild bool
	collectNewestBase   string
)

func init() {
	collectCmd.Flags().StringVar(&collectOutput, "output", "", "Output file path (default: {name}.json, else {scan-path-basename}.json, else sbom.json)")
	collectCmd.Flags().StringVar(&collectScanPath, "scan-path", defaultScanPath(), "Filesystem root path to scan")
	collectCmd.Flags().StringSliceVar(&collectSkip, "skip", nil, "Sources to skip (e.g. --skip npm,pypi)")
	collectCmd.Flags().StringSliceVar(&collectOnly, "only", nil, "Collect only these sources (e.g. --only windows); cannot be combined with --skip")
	collectCmd.MarkFlagsMutuallyExclusive("only", "skip")
	collectCmd.Flags().BoolVar(&collectVerbose, "verbose", false, "Enable verbose logging")
	collectCmd.Flags().StringVar(&collectImage, "image", "", "Docker image to scan (e.g. nginx:latest, registry.example.com/app:v1)")
	collectCmd.Flags().StringVar(&collectPlatform, "platform", "", "Platform of the image to scan, e.g. linux/amd64 or linux/arm64 (default: the Docker daemon's image as it is, linux/amd64 from a registry)")
	collectCmd.Flags().StringVar(&collectDockerfile, "dockerfile", "", "Dockerfile path: also scan the base image from its FROM instruction")
	collectCmd.Flags().BoolVar(&collectCheckRebuild, "check-rebuild", false, "With --image, look up the newest build of the image it is built on, for heretix-management to tell which findings a rebuild alone clears (requires network)")
	collectCmd.Flags().StringVar(&collectNewestBase, "newest-base", "", "The image that --image is built on, e.g. node:22-slim, when --check-rebuild cannot tell; implies --check-rebuild")
	collectCmd.Flags().StringVar(&collectFormat, "format", "cyclonedx", "Output format: cyclonedx, the only one (the heretix inventory JSON, --format json, has been removed)")
	collectCmd.Flags().StringVar(&collectName, "name", "", "Override hostname in output (useful to distinguish multiple projects on the same host)")
	collectCmd.Flags().StringVar(&collectLifecycle, "lifecycle", "", "Lifecycle phase recorded in the SBOM: operations, pre-build, build, post-build, design or discovery (default: operations for a filesystem root, pre-build for a directory, post-build for an image)")
	collectCmd.Flags().StringVar(&collectAuthor, "author", "", "Organization responsible for the SBOM, recorded as metadata.authors (default: none, since heretix-cli cannot know it)")
	collectCmd.Flags().BoolVar(&collectBuildTools, "build-tools", false, buildToolsFlagHelp)
	collectCmd.Flags().StringVar(&collectRuntime, "process-info", "on", runtimeFlagHelp)
	collectCmd.Flags().StringVar(&collectRuntime, "runtime", "on", runtimeFlagHelp)
	_ = collectCmd.Flags().MarkDeprecated("runtime", runtimeDeprecation)
	rootCmd.AddCommand(collectCmd)
}

func runCollect(cmd *cobra.Command, args []string) error {
	if collectVerbose {
		log.SetFlags(log.Ltime | log.Lshortfile)
	}

	if collectFormat != "cyclonedx" {
		fmt.Fprintf(stderr, "Error: --format %s is not supported. The heretix inventory JSON (--format json) has been removed: collect writes a CycloneDX SBOM, which check, submit and upload read.\n", collectFormat)
		os.Exit(2)
	}

	skip, err := collectorSkip(collectOnly, collectSkip)
	if err != nil {
		return err
	}
	if collectLifecycle != "" && !validLifecycle(collectLifecycle) {
		return fmt.Errorf("--lifecycle %q: use one of %s", collectLifecycle, strings.Join(lifecyclePhases, ", "))
	}
	if err := validRuntimeMode(collectRuntime); err != nil {
		return err
	}
	if err := validDockerfileFlag(collectImage, collectDockerfile); err != nil {
		return err
	}
	if err := validRebuildFlags(collectImage, collectCheckRebuild, collectNewestBase); err != nil {
		return err
	}
	if err := useBuildTools(collectBuildTools, collectImage != "" || collectDockerfile != ""); err != nil {
		return err
	}

	// From here on an error is not about the flags: Execute prints it, once and without the usage.
	cmd.SilenceUsage, cmd.SilenceErrors = true, true

	if collectImage != "" {
		return runCollectWithImage(skip)
	}

	root, err := resolveScanPath(collectScanPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Scanning packages (scan-path: %s)...\n", scanPathLabel(collectScanPath, root))
	describeCollectors(collectOnly, collectSkip)

	_, intr, stop := interruptContext()
	defer stop()
	defer intr.onInterrupt(collector.CleanupTemporary)()
	var inv *inventory.Inventory
	intr.walk(func() { inv, err = collector.CollectAll(root, skip, collectVerbose, false, nil) })
	if err != nil {
		return fmt.Errorf("collection failed: %w", err)
	}
	if err := applyRuntimeFacts(inv, root, collectRuntime, collectVerbose); err != nil {
		return err
	}

	if collectName != "" {
		inv.Hostname = collectName
	}
	// The host itself, not a part of it nor another asset collected on it.
	if isFilesystemRoot(root) && collectName == "" {
		inv.Schedule = hostSchedule()
	}

	out := resolveOutputPath()
	if err := writeSBOM(inv, out); err != nil {
		return err
	}

	fmt.Fprintf(stderr, "Collected %d packages -> %s\n", len(inv.Packages), out)
	noteInstalledPrograms(inv)
	return incompleteSBOM(inv, out)
}

func runCollectWithImage(skip []string) error {
	ctx, intr, stop := interruptContext()
	defer stop()

	images, err := imagesToScan(collectImage, collectDockerfile)
	if err != nil {
		return err
	}

	var allPkgs []inventory.Package
	var combinedInv *inventory.Inventory

	var primary container.Info
	for _, imageRef := range images {
		fmt.Fprintf(stderr, "Loading image %s...\n", termsafe.Text(imageRef))
		rootfs, info, cleanup, err := container.ExtractImageWith(ctx, imageRef, container.Options{Platform: collectPlatform, Verbose: collectVerbose})
		if err != nil {
			return fmt.Errorf("extract image %s: %w", imageRef, err)
		}
		if info.Notice != "" {
			fmt.Fprintf(stderr, "Note: %s\n", info.Notice)
		}

		fmt.Fprintf(stderr, "Scanning image %s%s...\n", termsafe.Text(imageRef), platformSuffix(info.Platform))
		release := intr.onInterrupt(cleanup)
		var inv *inventory.Inventory
		intr.walk(func() { inv, err = collector.CollectAll(rootfs, skip, collectVerbose, true, info.Env) })
		release()
		cleanup()
		if err != nil {
			return fmt.Errorf("collection failed for %s: %w", imageRef, err)
		}

		if combinedInv == nil {
			combinedInv = inv
			primary = info
		} else {
			combinedInv.FailedCollectors = append(combinedInv.FailedCollectors, inv.FailedCollectors...)
			combinedInv.UnreadFiles = append(combinedInv.UnreadFiles, inv.UnreadFiles...)
		}
		allPkgs = append(allPkgs, inv.Packages...)
	}

	combinedInv.Packages = inventory.Deduplicate(allPkgs)
	combinedInv.Type = "docker_image"
	combinedInv.ImageDigest = primary.Digest
	combinedInv.ImagePlatform = primary.Platform
	if collectName != "" {
		combinedInv.Hostname = collectName
	} else {
		combinedInv.Hostname = collectImage
	}

	if collectCheckRebuild || collectNewestBase != "" {
		if err := checkRebuild(ctx, intr, combinedInv, primary, skip); err != nil {
			return err
		}
	}

	out := resolveOutputPath()
	if err := writeSBOM(combinedInv, out); err != nil {
		return err
	}

	fmt.Fprintf(stderr, "Collected %d packages -> %s\n", len(combinedInv.Packages), out)
	return incompleteSBOM(combinedInv, out)
}

// resolveOutputPath determines the output file path using the following priority:
//  1. --output (explicitly set)
//  2. --name + ".json"
//  3. basename of --scan-path + ".json" (skipped for root paths like "/" or "C:\")
//  4. "sbom.json"
func resolveOutputPath() string {
	if collectOutput != "" {
		return collectOutput
	}
	if collectName != "" {
		return collectName + ".json"
	}
	base := filepath.Base(collectScanPath)
	// Exclude root-like basenames (e.g. "/", "\", "C:\")
	if base != "" && base != "." && base != "/" && base != "\\" && !strings.HasSuffix(base, ":\\") {
		return base + ".json"
	}
	return "sbom.json"
}

// lifecyclePhases are the CycloneDX phases --lifecycle accepts ("decommission"
// describes software being retired, which collect never looks at).
var lifecyclePhases = []string{"operations", "pre-build", "build", "post-build", "design", "discovery"}

func validLifecycle(phase string) bool {
	for _, p := range lifecyclePhases {
		if p == phase {
			return true
		}
	}
	return false
}

// inferLifecycle is the phase an SBOM gets when --lifecycle is not given. A
// filesystem root is a running system ("operations"): its OS packages are
// installed, and the lockfiles found on it belong to deployed applications. Any
// other directory is taken for a project checkout ("pre-build"); a deployed
// application directory such as /opt/app is "operations" too, which heretix-cli
// cannot tell apart, so --lifecycle overrides it. An image is a built artifact
// that may or may not be running ("post-build").
func inferLifecycle(scanPath string, image bool) cdx.LifecyclePhase {
	if image {
		return cdx.LifecyclePhasePostBuild
	}
	if isFilesystemRoot(scanPath) {
		return cdx.LifecyclePhaseOperations
	}
	return cdx.LifecyclePhasePreBuild
}

// isFilesystemRoot reports whether path is "/" or a drive root such as "C:".
func isFilesystemRoot(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	return filepath.Dir(abs) == abs
}

// sbomVersion is heretix-cli's version, with the commit added to a "dev" build
// so that an SBOM from a local build still says which code wrote it.
func sbomVersion() string {
	if rootCmd.Version == "dev" {
		return "dev (" + sbom.BuildRevision() + ")"
	}
	return rootCmd.Version
}

func writeSBOM(inv *inventory.Inventory, path string) error {
	phase := cdx.LifecyclePhase(collectLifecycle)
	if phase == "" {
		phase = inferLifecycle(collectScanPath, inv.Type == "docker_image")
	}
	bom := sbom.GenerateCycloneDX(inv, sbom.Generator{Name: "heretix-cli", Version: sbomVersion(), Lifecycle: phase, Author: collectAuthor})
	if err := sbom.WriteToFile(bom, path); err != nil {
		return fmt.Errorf("write cyclonedx output: %w", err)
	}
	return nil
}

// platformSuffix is " (linux/arm64)" for the line that says which image is being scanned,
// and nothing when the image does not say.
func platformSuffix(platform string) string {
	if platform == "" {
		return ""
	}
	return " (" + platform + ")"
}
