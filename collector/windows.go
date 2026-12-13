package collector

import (
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
)

// windowsVersionKey is the registry key the Windows release and build are
// read from, recorded as the package's Location.
const windowsVersionKey = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// windowsServerReleases maps the OS build of each Windows Server release that
// heretix-api imports from MSRC to its name. A release keeps its build for its
// whole life; the monthly cumulative updates raise only the UBR. Keep in line
// with heretix-api's WINDOWS_SERVER_BUILDS.
var windowsServerReleases = map[uint64]string{
	14393: "2016",
	17763: "2019",
	20348: "2022",
	26100: "2025",
}

// windowsVersion is what readWindowsVersion reads from windowsVersionKey.
type windowsVersion struct {
	ProductName      string // "Windows Server 2022 Standard", for messages only
	InstallationType string // "Client", "Server", "Server Core" or "Nano Server"
	Major, Minor     uint64 // 10, 0
	Build            uint64 // CurrentBuild: 20348
	UBR              uint64 // update build revision: 5761
	HasUBR           bool
}

// WindowsCollector reports the Windows Server release the host runs as one
// package, named as MSRC names the product ("Windows Server 2022", or
// "Windows Server 2022 (Server Core installation)") and versioned by its full
// OS build including the UBR ("10.0.20348.5761"). heretix-api matches it
// against the build of the update that fixes each CVE. Each .NET Framework
// release installed on the server is another package (dotnet_framework.go).
//
// It describes the live host, so it only runs for a scan of the filesystem
// root, like the global npm and pip fallbacks (see isFilesystemRoot).
type WindowsCollector struct{}

func (c *WindowsCollector) Name() string { return "windows" }

func (c *WindowsCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	if isContainer || !isFilesystemRoot(scanPath) {
		return nil, nil
	}
	v, err := readWindowsVersion()
	if err != nil {
		return nil, fmt.Errorf("read the Windows version from %s: %w", windowsVersionKey, err)
	}
	p, ok, warning := windowsServerPackage(v)
	if warning != "" {
		log.Printf("Warning: %s", warning)
	}
	if !ok {
		if verbose {
			log.Printf("[windows] %q (%s, build %d) is not a Windows Server release to check", v.ProductName, v.InstallationType, v.Build)
		}
		return nil, nil
	}
	if verbose {
		log.Printf("[windows] %s %s", p.Name, p.Version)
	}
	// Best effort: without them every finding is reported, as before.
	if features, err := readWindowsFeatures(); err != nil {
		if verbose {
			log.Printf("[windows] installed features not read, so role findings cannot be set aside: %v", err)
		}
	} else {
		p.Features = features
		if verbose {
			log.Printf("[windows] %d optional features installed", len(features))
		}
	}
	pkgs := []inventory.Package{p}
	// Best effort as well: the OS is checked either way.
	if dn, err := readDotNetFramework(); err != nil {
		if verbose {
			log.Printf("[windows] .NET Framework not read: %v", err)
		}
	} else {
		more, warnings := dotNetFrameworkPackages(windowsServerReleases[v.Build], dn)
		for _, w := range warnings {
			log.Printf("Warning: %s", w)
		}
		if verbose {
			for _, d := range more {
				log.Printf("[windows] %s %s", d.Name, d.Version)
			}
		}
		pkgs = append(pkgs, more...)
	}
	// And Exchange Server, when the server has it.
	if ex, err := readExchange(); err != nil {
		if verbose {
			log.Printf("[windows] Exchange Server not read: %v", err)
		}
	} else {
		more, warning := exchangePackage(ex)
		if warning != "" {
			log.Printf("Warning: %s", warning)
		}
		if verbose {
			for _, d := range more {
				log.Printf("[windows] %s %s", d.Name, d.Version)
			}
		}
		pkgs = append(pkgs, more...)
	}
	// And the SQL Server instances, when the server has any.
	if instances, err := readSQLServer(); err != nil {
		if verbose {
			log.Printf("[windows] SQL Server not read: %v", err)
		}
	} else {
		more, warnings := sqlServerPackages(instances)
		for _, w := range warnings {
			log.Printf("Warning: %s", w)
		}
		if verbose {
			for _, d := range more {
				log.Printf("[windows] %s %s", d.Name, d.Version)
			}
		}
		pkgs = append(pkgs, more...)
	}
	return pkgs, nil
}

// parseWindowsFeatures reads the feature names readWindowsFeatures' query
// prints, one per line, into a sorted, de-duplicated list. Never nil: a
// server with nothing optional installed is known to have none.
func parseWindowsFeatures(out string) []string {
	seen := map[string]bool{}
	features := []string{}
	for _, line := range strings.Split(out, "\n") {
		name := strings.TrimSpace(line)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		features = append(features, name)
	}
	sort.Strings(features)
	return features
}

// windowsServerPackage builds the package for a Windows Server host. ok is
// false for anything else: a client Windows, Nano Server (serviced as a
// container image), or a release heretix-api does not import. warning
// explains a Windows Server that is left out, so a scan does not look as if
// it had checked the OS.
func windowsServerPackage(v windowsVersion) (p inventory.Package, ok bool, warning string) {
	var suffix string
	switch v.InstallationType {
	case "Server":
	case "Server Core":
		suffix = " (Server Core installation)"
	default:
		return inventory.Package{}, false, ""
	}

	release, known := windowsServerReleases[v.Build]
	if !known {
		return inventory.Package{}, false, fmt.Sprintf(
			"%s (build %d) is not covered by the OS vulnerability check; only Windows Server 2016, 2019, 2022 and 2025 are",
			v.ProductName, v.Build)
	}
	// Without the UBR the version would read as the release's first build,
	// and every CVE fixed since would be reported.
	if !v.HasUBR {
		return inventory.Package{}, false, fmt.Sprintf(
			"%s: the update build revision (UBR) could not be read, so the OS is not checked", v.ProductName)
	}

	return inventory.Package{
		Name:      "Windows Server " + release + suffix,
		Version:   fmt.Sprintf("%d.%d.%d.%d", v.Major, v.Minor, v.Build, v.UBR),
		Ecosystem: "advisory",
		Source:    "windows-registry",
		Location:  windowsVersionKey,
		Supplier:  "Microsoft Corporation",
	}, true, ""
}

// WindowsServerPackageFromRegistry builds the OS package from registry values
// read by something other than WindowsCollector, as a tool that works from a
// saved copy of them does. ubr is nil when the value could not be read. The
// returned warning explains a Windows Server that is left out (ok is false).
func WindowsServerPackageFromRegistry(productName, installationType string, major, minor, build uint64, ubr *uint64) (p inventory.Package, ok bool, warning string) {
	v := windowsVersion{
		ProductName:      productName,
		InstallationType: installationType,
		Major:            major,
		Minor:            minor,
		Build:            build,
	}
	if ubr != nil {
		v.UBR, v.HasUBR = *ubr, true
	}
	return windowsServerPackage(v)
}

// ParseWindowsFeatures reads a list of feature names, one per line, into the
// sorted, de-duplicated list WindowsCollector puts on the package.
func ParseWindowsFeatures(text string) []string { return parseWindowsFeatures(text) }

// WindowsOSName is how the OS reads in an asset list: the product name from
// the registry with the full build in brackets ("Windows Server 2022 Standard
// (10.0.20348.5761)"), or the build alone when there is no product name.
// Windows 11 still reports "Windows 10 ..." as its ProductName, so a client
// build from 22000 on is named for what it is.
func WindowsOSName(productName string, build uint64, version string) string {
	name := strings.TrimSpace(productName)
	if name == "" {
		return "Microsoft Windows " + version
	}
	if build >= 22000 && strings.HasPrefix(name, "Windows 10") {
		name = "Windows 11" + strings.TrimPrefix(name, "Windows 10")
	}
	return name + " (" + version + ")"
}
