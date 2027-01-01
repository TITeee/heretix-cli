package collector

import (
	"errors"
	"fmt"
	"log"
	"regexp"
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
// The programs Windows lists as installed come along, listed but never checked
// (windows_programs.go).
//
// It describes the live host, so it only runs for a scan of the filesystem
// root, like the global npm and pip fallbacks (see isFilesystemRoot).
type WindowsCollector struct{}

// windowsHost reads the live host; tests put fixed values in its place.
type windowsHost struct {
	version   func() (windowsVersion, error)
	features  func() ([]string, error)
	dotNet    func() (dotNetFrameworkInstall, error)
	exchange  func() (exchangeInstall, error)
	sqlServer func() ([]sqlServerInstance, error)
	programs  func() (entries []uninstallEntry, unreadProfiles []error, err error)
}

var liveWindowsHost = windowsHost{
	version: readWindowsVersion, features: readWindowsFeatures, dotNet: readDotNetFramework,
	exchange: readExchange, sqlServer: readSQLServer, programs: readUninstallEntries,
}

func (c *WindowsCollector) Name() string { return "windows" }

func (c *WindowsCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	if isContainer || !isFilesystemRoot(scanPath) {
		return nil, nil
	}
	return liveWindowsHost.packages(verbose)
}

func (h windowsHost) packages(verbose bool) ([]inventory.Package, error) {
	v, err := h.version()
	if err != nil {
		return nil, fmt.Errorf("read the Windows version from %s: %w", windowsVersionKey, err)
	}
	p, ok, warning := windowsServerPackage(v)
	if warning != "" {
		log.Printf("Warning: %s", warning)
	}
	if !v.isServer() {
		return nil, nil
	}
	// Exchange and SQL Server are judged by their own builds, so they are read
	// whether or not the OS could be reported.
	var pkgs []inventory.Package
	if ok {
		pkgs = append(pkgs, h.osPackage(p, verbose))
	}
	if release := windowsServerReleases[v.Build]; release != "" {
		pkgs = append(pkgs, h.dotNetPackages(release, verbose)...)
	}
	pkgs = append(pkgs, h.serverProducts(verbose)...)
	return append(pkgs, h.programList(verbose)...), nil
}

// osPackage is the OS package with the features installed on the server.
func (h windowsHost) osPackage(p inventory.Package, verbose bool) inventory.Package {
	if verbose {
		log.Printf("[windows] %s %s", p.Name, p.Version)
	}
	// Best effort: without them every finding is reported, as before.
	if features, err := h.features(); err != nil {
		if verbose {
			log.Printf("[windows] installed features not read, so role findings cannot be set aside: %v", err)
		}
	} else {
		p.Features = features
		if verbose {
			log.Printf("[windows] %d optional features installed", len(features))
		}
	}
	return p
}

// dotNetPackages are the .NET Framework releases installed on a Windows Server
// release ("2022"). Best effort: the OS is checked either way.
func (h windowsHost) dotNetPackages(release string, verbose bool) []inventory.Package {
	dn, err := h.dotNet()
	if err != nil {
		if !errors.Is(err, errNoDotNet) {
			noteUnread(verbose, "windows", ".NET Framework", err)
		} else if verbose {
			log.Printf("[windows] %v", err)
		}
		return nil
	}
	pkgs, unread, warnings := dotNetFrameworkPackages(release, dn)
	for _, w := range unread {
		noteUnread(verbose, "windows", ".NET Framework", errors.New(w))
	}
	for _, w := range warnings {
		log.Printf("Warning: %s", w)
	}
	if verbose {
		for _, d := range pkgs {
			log.Printf("[windows] %s %s", d.Name, d.Version)
		}
	}
	return pkgs
}

// serverProducts are Exchange Server and the SQL Server instances, when the
// server has any. Best effort, as the .NET Framework.
func (h windowsHost) serverProducts(verbose bool) []inventory.Package {
	var pkgs []inventory.Package
	if ex, err := h.exchange(); err != nil {
		noteUnread(verbose, "windows", "Exchange Server", err)
	} else {
		more, warning := exchangePackage(ex)
		if ex.Installed && !ex.HasVersion {
			noteUnread(verbose, "windows", "Exchange Server", errors.New(warning))
		} else if warning != "" {
			log.Printf("Warning: %s", warning)
		}
		if verbose {
			for _, d := range more {
				log.Printf("[windows] %s %s", d.Name, d.Version)
			}
		}
		pkgs = append(pkgs, more...)
	}
	if instances, err := h.sqlServer(); err != nil {
		noteUnread(verbose, "windows", "SQL Server", err)
	} else {
		more, unread := sqlServerPackages(instances)
		for _, w := range unread {
			noteUnread(verbose, "windows", "SQL Server", errors.New(w))
		}
		if verbose {
			for _, d := range more {
				log.Printf("[windows] %s %s", d.Name, d.Version)
			}
		}
		pkgs = append(pkgs, more...)
	}
	return pkgs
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

// isServer is whether the host is a Windows Server: not a client Windows, nor
// Nano Server, which is serviced as a container image.
func (v windowsVersion) isServer() bool {
	return v.InstallationType == "Server" || v.InstallationType == "Server Core"
}

var windowsServerName = regexp.MustCompile(`^Windows Server (\d{4}(?: R2)?)\b`)

// otherWindowsServerRelease names a release heretix-api does not import: by the
// product name when it says one, else by the build. An annual channel release
// (23H2, build 25398) calls itself 2022, whose fixes are not its own, so a name
// that belongs to an imported release is not used.
func otherWindowsServerRelease(v windowsVersion) string {
	if m := windowsServerName.FindStringSubmatch(v.ProductName); m != nil {
		imported := false
		for _, name := range windowsServerReleases {
			imported = imported || name == m[1]
		}
		if !imported {
			return m[1]
		}
	}
	return fmt.Sprintf("build %d", v.Build)
}

// windowsServerPackage builds the package for a Windows Server host. A release
// heretix-api does not import is reported too, so that what reads the SBOM can
// say it was not checked; warning says so here. ok is false when there is
// nothing to report: a client Windows, Nano Server, or a server whose update
// revision could not be read. warning explains each of them, so a scan does not
// look as if it had checked the OS.
func windowsServerPackage(v windowsVersion) (p inventory.Package, ok bool, warning string) {
	if !v.isServer() {
		return inventory.Package{}, false, fmt.Sprintf(
			"%s is not covered, so neither Windows nor the Microsoft products on it are checked; only Windows Server 2016, 2019, 2022 and 2025 are",
			WindowsOSName(v.ProductName, v.Build, fmt.Sprintf("build %d", v.Build)))
	}
	var suffix string
	if v.InstallationType == "Server Core" {
		suffix = " (Server Core installation)"
	}

	release, known := windowsServerReleases[v.Build]
	if !known {
		version := fmt.Sprint(v.Build)
		if v.Major > 0 { // not recorded before Windows Server 2016
			version = fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Build)
		}
		if v.HasUBR {
			version += fmt.Sprintf(".%d", v.UBR)
		}
		return windowsOSPackage("Windows Server "+otherWindowsServerRelease(v)+suffix, version), true, fmt.Sprintf(
			"%s (build %d) is not covered: vulnerabilities in the OS and the .NET Framework are not reported; only those of Windows Server 2016, 2019, 2022 and 2025 are",
			v.ProductName, v.Build)
	}
	// Without the UBR the version would read as the release's first build,
	// and every CVE fixed since would be reported.
	if !v.HasUBR {
		return inventory.Package{}, false, fmt.Sprintf(
			"%s: the update build revision (UBR) could not be read, so the OS is not checked", v.ProductName)
	}

	return windowsOSPackage("Windows Server "+release+suffix, fmt.Sprintf("%d.%d.%d.%d", v.Major, v.Minor, v.Build, v.UBR)), true, ""
}

func windowsOSPackage(name, version string) inventory.Package {
	return inventory.Package{
		Name:      name,
		Version:   version,
		Ecosystem: "advisory",
		Source:    "windows-registry",
		Location:  windowsVersionKey,
		Supplier:  "Microsoft Corporation",
	}
}

// WindowsServerPackageFromRegistry builds the OS package from registry values
// read by something other than WindowsCollector, as a tool that works from a
// saved copy of them does. ubr is nil when the value could not be read. The
// returned warning explains one that is not checked: a release heretix-api does
// not import, which is still reported, or one that is left out (ok is false).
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
