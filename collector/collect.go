package collector

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// isFilesystemRoot reports whether scanPath resolves to the root of its
// filesystem — "/" on Unix, or a drive root like "C:\" on Windows — as
// opposed to any subdirectory, including ".".
//
// Collectors that fall back to querying this host's own global package
// manager state (npm/pnpm's "npm list -g", pip's "pip list") should only do
// so when the scan is actually meant to audit the whole live system.
// Otherwise a scan scoped to one project directory (e.g. "collect --scan-path
// .") can report whatever happens to be globally installed on the scanning
// machine as if it belonged to that project — see the 2026-08-30
// false-positive investigation, where scanning heretix-cli's own source tree
// (a Go project with no npm dependencies at all) picked up an unrelated
// globally-installed pnpm and its CVEs. This mirrors the existing convention
// in dpkg.go, which only falls back to the live "dpkg-query" command when
// scanPath == "/".
func isFilesystemRoot(scanPath string) bool {
	abs, err := filepath.Abs(scanPath)
	if err != nil {
		return false
	}
	return filepath.Dir(abs) == abs
}

// CollectorNames are the names --skip and --only take, one per collector. A
// collector some systems never register (windows on Linux, rpm on a Windows
// host) is still named, so a script can use one list everywhere.
var CollectorNames = []string{"rpm", "dpkg", "apk", "windows", "pypi", "npm", "go", "gobinary", "composer", "cargo", "bundler", "nuget", "wordpress", "runtimes", "maven", "gradle", "jar"}

// SkipAllExcept turns an --only list into the skip list CollectAll takes: every
// collector but the ones named. Names are case-insensitive. An unknown name is
// an error, unlike for --skip, where one is harmless: a mistyped --only would
// otherwise skip everything and write an empty SBOM without a word.
func SkipAllExcept(only []string) ([]string, error) {
	keep := make(map[string]bool)
	for _, name := range only {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		known := false
		for _, n := range CollectorNames {
			if n == name {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("--only: unknown collector %q (one of: %s)", name, strings.Join(CollectorNames, ", "))
		}
		keep[name] = true
	}
	if len(keep) == 0 {
		return nil, fmt.Errorf("--only needs at least one collector (one of: %s)", strings.Join(CollectorNames, ", "))
	}
	var skip []string
	for _, n := range CollectorNames {
		if !keep[n] {
			skip = append(skip, n)
		}
	}
	return skip, nil
}

// imageEnvKeys are the environment variables a collector reads to find a
// toolchain's non-default location, applied from the scanned image's own
// declared ENV during an image scan. A static rootfs extraction never runs
// the image, so an image's own ENV is otherwise invisible even when its
// Dockerfile sets one of these -- found scanning a real container built
// from the official Ruby image, which sets BUNDLE_APP_CONFIG=/usr/local/bundle
// so bundle's own config and cache stay out of the app directory; the same
// reasoning applies to CARGO_HOME.
var imageEnvKeys = map[string]bool{
	"BUNDLE_APP_CONFIG": true,
	"BUNDLE_WITHOUT":    true,
	"CARGO_HOME":        true,
}

// applyImageEnv temporarily sets this process's environment to the scanned
// image's own declared values for imageEnvKeys, for the extent of one
// Progress is where CollectAll says which collector is running and what it found; standard error
// by default, io.Discard for a command that reports in its own words (remediate).
var Progress io.Writer = os.Stderr

// CollectAll run, and returns a function that restores whatever was there
// before (including "was unset"). A live scan (isContainer false) or an
// image with no declared ENV is a no-op with a no-op restore, since the
// real process environment is already the correct one for collectors to
// read directly.
func applyImageEnv(isContainer bool, imageEnv []string) func() {
	if !isContainer || len(imageEnv) == 0 {
		return func() {}
	}

	declared := make(map[string]string, len(imageEnv))
	for _, kv := range imageEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			declared[k] = v
		}
	}

	type saved struct {
		value string
		had   bool
	}
	previous := make(map[string]saved, len(imageEnvKeys))
	for k := range imageEnvKeys {
		v, had := os.LookupEnv(k)
		previous[k] = saved{value: v, had: had}
		if dv, ok := declared[k]; ok {
			os.Setenv(k, dv)
		} else if had {
			os.Unsetenv(k)
		}
	}

	return func() {
		for k, s := range previous {
			if s.had {
				os.Setenv(k, s.value)
			} else {
				os.Unsetenv(k)
			}
		}
	}
}

// CollectAll runs all collectors (except those in skip) and returns a deduplicated inventory.
// isContainer should be true when scanning an extracted container rootfs — on Windows this
// re-enables the Linux OS package collectors (RPM, DPKG, APK) which are otherwise skipped.
// imageEnv is the scanned image's own declared environment (container.Info.Env), used only
// when isContainer; pass nil for a live host scan, where the real process environment is
// already the one to read.
func CollectAll(scanPath string, skip []string, verbose bool, isContainer bool, imageEnv []string) (*inventory.Inventory, error) {
	restoreEnv := applyImageEnv(isContainer, imageEnv)
	defer restoreEnv()

	skipSet := make(map[string]bool)
	for _, s := range skip {
		skipSet[strings.ToLower(s)] = true
	}

	collectors := []Collector{}
	if runtime.GOOS != "windows" || isContainer {
		collectors = append(collectors, &RPMCollector{}, &DPKGCollector{}, &APKCollector{})
	}
	if runtime.GOOS == "windows" && !isContainer {
		collectors = append(collectors, &WindowsCollector{})
	}
	collectors = append(collectors, &PyPICollector{}, &NPMCollector{}, &GoCollector{}, &GoBinaryCollector{}, &ComposerCollector{}, &CargoCollector{}, &BundlerCollector{}, &NuGetCollector{}, &WordPressCollector{}, &RuntimesCollector{}, &MavenCollector{}, &GradleCollector{}, &JARCollector{})

	takeUnread("") // what an earlier run left
	hostname, _ := os.Hostname()
	osInfo := detectOSInfo(scanPath)
	// An image that does not say what it is (built from scratch) is not this Windows host.
	if runtime.GOOS == "windows" && !isContainer && osInfo.ID == "unknown" {
		osInfo = detectOSInfoWindows()
	}
	inv := inventory.New(hostname, osInfo)

	var allPkgs, programs []inventory.Package
	activeCollectors := 0

	var toRun []Collector
	for _, c := range collectors {
		if skipSet[c.Name()] {
			if verbose {
				log.Printf("[collect] skipping %s collector", c.Name())
			}
			continue
		}
		toRun = append(toRun, c)
	}

	// A collector can walk the whole filesystem for minutes, so say which one is
	// running and what it found: without this a long scan looks hung.
	for i, c := range toRun {
		activeCollectors++
		fmt.Fprintf(Progress, "  [%d/%d] %s...\n", i+1, len(toRun), c.Name())
		start := time.Now()

		pkgs, err := c.Collect(scanPath, verbose, isContainer)
		elapsed := time.Since(start).Round(100 * time.Millisecond)
		if err != nil {
			log.Printf("Warning: %s collector failed after %s: %v", c.Name(), elapsed, err)
			inv.FailedCollectors = append(inv.FailedCollectors, c.Name())
			continue
		}
		pkgs, listed := splitPrograms(pkgs)
		note := ""
		if len(listed) > 0 {
			note = fmt.Sprintf(" and %d installed programs", len(listed))
		}
		fmt.Fprintf(Progress, "  [%d/%d] %s: %d packages%s in %s\n", i+1, len(toRun), c.Name(), len(pkgs), note, elapsed)
		programs = append(programs, listed...)
		allPkgs = append(allPkgs, pkgs...)
	}

	// activeCollectors is counted from what actually ran (not len(collectors) -
	// len(skipSet)), since --skip may name a collector this platform never
	// registers in the first place (e.g. "rpm" on a non-container Windows scan) —
	// subtracting those would make this go negative and misfire on every run.
	// The > 0 guard also means an intentional "skip everything" isn't treated as
	// a failure: 0 ran, 0 failed, nothing to warn about.
	if activeCollectors > 0 && len(inv.FailedCollectors) >= activeCollectors {
		return nil, fmt.Errorf("all collectors failed")
	}
	// Skipping everything is allowed, but the SBOM is then empty, which is easy to
	// mistake for a clean system: say so. It also catches an --only naming a
	// collector that does not run here (windows on Linux, rpm on a Windows host).
	if activeCollectors == 0 && len(skipSet) > 0 {
		log.Printf("Warning: no collector ran. Every collector available for this scan was skipped; " +
			"windows runs only on a Windows host scanning its root, and rpm, dpkg and apk only on Linux or for an image.")
	}

	root := ""
	if isContainer {
		root = scanPath
	}
	if w := safefile.SkippedWarning(root); w != "" {
		log.Print(w)
	}
	var unsupported []string
	inv.UnreadFiles, unsupported = takeUnread(root)
	if w := unreadWarning(inv.UnreadFiles); w != "" {
		log.Print(w)
	}
	if w := unsupportedWarning(unsupported); w != "" {
		log.Print(w)
	}

	if !isContainer {
		relaxForHost(allPkgs)
	}

	// Before stripScanPathPrefix: it matches Locations against the rootfs path.
	markOSManaged(allPkgs, scanPath, verbose)
	warnUncheckedRuntimes(allPkgs, scanPath)

	if isContainer {
		allPkgs = stripScanPathPrefix(allPkgs, scanPath)
	}

	inv.Packages = inventory.Deduplicate(allPkgs)
	inv.Programs = programs
	return inv, nil
}

// stripScanPathPrefix removes the temporary rootfs prefix from each package's
// Location so that container scan results show paths as they appear inside the
// image (e.g. "/var/www/html/composer.lock") rather than the host temp dir.
func stripScanPathPrefix(pkgs []inventory.Package, scanPath string) []inventory.Package {
	prefix := filepath.ToSlash(scanPath)
	for i, p := range pkgs {
		loc := filepath.ToSlash(p.Location)
		if strings.HasPrefix(loc, prefix) {
			pkgs[i].Location = strings.TrimPrefix(loc, prefix)
			if pkgs[i].Location == "" {
				pkgs[i].Location = "/"
			}
		}
	}
	return pkgs
}

// detectOSInfo reads <scanPath>/etc/os-release (or /usr/lib/os-release as fallback)
// to populate OS metadata. Alpine Linux uses a symlink for /etc/os-release which
// may not be resolved correctly after tar extraction, so both paths are tried.
// "unknown" when there is neither: what this machine runs is for the caller to add.
func detectOSInfo(scanPath string) inventory.OSInfo {
	info := inventory.OSInfo{
		ID:        "unknown",
		VersionID: "unknown",
		Name:      "Unknown",
	}

	// Always try os-release first — this handles container rootfs scans on any platform.
	candidates := []string{
		filepath.Join(scanPath, "etc", "os-release"),
		filepath.Join(scanPath, "usr", "lib", "os-release"),
	}

	var data []byte
	for _, p := range candidates {
		if d, err := safefile.ReadFile(p); err == nil {
			data = d
			break
		}
	}

	if data != nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch k {
			case "ID":
				info.ID = v
			case "VERSION_ID":
				info.VersionID = v
			case "PRETTY_NAME":
				info.Name = v
			}
		}
		return info
	}

	return info
}

// detectOSInfoWindows queries `cmd /c ver` to populate OS metadata on Windows hosts.
// Example output: "Microsoft Windows [Version 10.0.19041.1234]"
func detectOSInfoWindows() inventory.OSInfo {
	fallback := inventory.OSInfo{ID: "windows", VersionID: "unknown", Name: "Microsoft Windows"}

	out, err := exec.Command("cmd", "/c", "ver").Output()
	if err != nil {
		return fallback
	}

	line := strings.TrimSpace(string(out))
	re := regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)
	ver := re.FindString(line)
	if ver == "" {
		return fallback
	}
	// The registry knows the product ("Windows Server 2022 Standard"); `ver`
	// only has the build, which is all that is left when the registry cannot be read.
	name := "Microsoft Windows " + ver
	if v, err := readWindowsVersion(); err == nil {
		name = WindowsOSName(v.ProductName, v.Build, ver)
	}
	return inventory.OSInfo{
		ID:        "windows",
		VersionID: ver,
		Name:      name,
	}
}
