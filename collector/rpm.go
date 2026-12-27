package collector

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	// go-rpmdb's sqlite backend opens databases through database/sql by
	// driver name ("sqlite") without importing a driver itself — the caller
	// is expected to register one. glebarez/go-sqlite is pure Go (no cgo),
	// which keeps heretix-cli's CGO_ENABLED=0 cross-compilation working.
	_ "github.com/glebarez/go-sqlite"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// RPMCollector collects packages from the RPM database.
type RPMCollector struct{}

func (c *RPMCollector) Name() string { return "rpm" }

// rpmDBDirs lists the directories, relative to a root, that hold the RPM
// database, in the order they are tried. Most distros use "var/lib/rpm"; some
// newer ones (e.g. openSUSE/SLE) moved it under "usr/lib/sysimage/rpm" to make
// /var read-only-friendly. A distro is not always known to use just one: an
// Oracle Linux 9 image keeps an empty database under "usr/lib/sysimage/rpm" and
// the real one, the one rpm itself reads, under "var/lib/rpm".
var rpmDBDirs = []string{
	filepath.Join("usr", "lib", "sysimage", "rpm"),
	filepath.Join("var", "lib", "rpm"),
}

// rpmDBFileNames are the filenames a database directory may hold, one per
// on-disk format: SQLite (RHEL/Fedora 9+ generation), NDB, and the legacy
// Berkeley DB. go-rpmdb identifies the actual format from each file's
// contents, not its name, so this list only needs to match filenames real RPM
// installations actually use.
var rpmDBFileNames = []string{"rpmdb.sqlite", "Packages.db", "Packages"}

func (c *RPMCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	opened, candidates, err := openRPMDatabase(scanPath, verbose)
	if err != nil {
		return nil, err
	}
	if opened == nil {
		if len(candidates) > 0 {
			// An installed OS always has packages. An RPM database with none is a stub
			// or an unreadable one, and saying nothing would read as "no vulnerabilities".
			log.Printf("Warning: the RPM database (%s) lists no packages, so no OS packages were collected", strings.Join(candidates, ", "))
		}
		return nil, nil
	}
	defer opened.db.Close()
	dbPath, entries := opened.path, opened.entries

	ecosystem := detectRPMEcosystem(scanPath)

	// The file paths some package requires ("/bin/sh"): only the files that
	// answer one of them are worth indexing, out of the hundreds of thousands
	// a host's packages own.
	requiredPaths := make(map[string]bool)
	for _, e := range entries {
		for _, r := range e.Requires {
			if strings.HasPrefix(r, "/") {
				requiredPaths[r] = true
			}
		}
	}

	var pkgs []inventory.Package
	var records []osDepRecord
	for _, e := range entries {
		// gpg-pubkey entries record an imported signing key, not an installed
		// package — they have no real version/release and never appear in any
		// vulnerability advisory.
		if e.Name == "gpg-pubkey" {
			continue
		}
		version := rpmEvr(e.Epoch, e.Version, e.Release)
		pkgs = append(pkgs, applyCategory(inventory.Package{
			Name:       e.Name,
			Version:    version,
			RawVersion: version,
			Ecosystem:  ecosystem,
			Source:     "rpm",
			License:    e.License,
			Arch:       e.Arch,
			Supplier:   e.Vendor,
		}, sourceNameFromSourceRPM(e.SourceRpm), ""))
		files, _ := e.InstalledFileNames()
		records = append(records, rpmDepRecord(e.Requires, e.Provides, files, requiredPaths))
	}
	linkOSDependencies(pkgs, records, detectOSInfo(scanPath).ID)

	if verbose {
		log.Printf("[rpm] collected %d packages from %s", len(pkgs), dbPath)
	}
	return pkgs, nil
}

// rpmDepRecord reads a package's Requires and Provides. rpm states both as
// capabilities: package names, shared libraries ("libc.so.6(GLIBC_2.34)(64bit)"),
// "config(bash)", file paths ("/bin/sh") and features of rpm itself. The
// database stores the version a dependency asks for apart from its name, and
// only the names are read. Left out of Requires: "rpmlib(...)" names a feature
// of rpm, not a package, and a boolean dependency, "(foo if bar)", is not
// evaluated. A file path is matched against the files the installed packages
// own, so a package's owned files count as provided when some package requires
// them.
func rpmDepRecord(requires, provides, files []string, requiredPaths map[string]bool) osDepRecord {
	rec := osDepRecord{Provides: provides}
	for _, r := range requires {
		if r == "" || strings.HasPrefix(r, "rpmlib(") || strings.HasPrefix(r, "(") {
			continue
		}
		rec.Requires = append(rec.Requires, osDependency{r})
	}
	for _, f := range files {
		if requiredPaths[f] {
			rec.Provides = append(rec.Provides, f)
		}
	}
	return rec
}

// openedRPMDB is the RPM database in use, with the packages it lists.
type openedRPMDB struct {
	db      *rpmdb.RpmDB
	path    string
	entries []*rpmdb.PackageInfo
}

// openRPMDatabase opens the RPM database in use under root: the first location
// whose database lists a package, since one that opens but is empty is a stub
// or a leftover, not the installed set (an Oracle Linux 9 image has one under
// usr/lib/sysimage/rpm, next to the real one under var/lib/rpm). The caller
// closes the returned database. It returns nil, with the locations found, when
// none lists a package, and nil with no locations when there is no database.
// An error is returned only when no location could be used and one failed to
// open or list.
func openRPMDatabase(root string, verbose bool) (*openedRPMDB, []string, error) {
	candidates := findRPMDatabases(root)
	var firstErr error
	for _, path := range candidates {
		db, err := rpmdb.Open(path)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("open rpm database %s: %w", path, err)
			}
			continue
		}
		entries, err := db.ListPackages()
		if err != nil {
			db.Close()
			if firstErr == nil {
				firstErr = fmt.Errorf("list packages from %s: %w", path, err)
			}
			continue
		}
		if len(entries) == 0 {
			db.Close()
			if verbose {
				log.Printf("[rpm] %s lists no packages, trying the next location", path)
			}
			continue
		}
		return &openedRPMDB{db: db, path: path, entries: entries}, candidates, nil
	}
	return nil, candidates, firstErr
}

// findRPMDatabases lists the RPM databases under root, trying each (directory,
// filename) combination in priority order, as the paths that exist as regular
// files. Empty when none exist, the normal outcome for a non-RPM-based image or
// host. The first one that lists a package is the one in use (see Collect).
func findRPMDatabases(root string) []string {
	var found []string
	for _, dir := range rpmDBDirs {
		for _, name := range rpmDBFileNames {
			path := filepath.Join(root, dir, name)
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				found = append(found, path)
			}
		}
	}
	return found
}

// rpmEvr formats a package's epoch/version/release the way rpm itself
// displays it: the epoch prefix is present only when non-zero, since that is
// the one piece of an RPM version string every comparison — rpm's own, and
// heretix-api's — treats as equivalent to no epoch at all.
func rpmEvr(epoch *int, version, release string) string {
	if epoch != nil && *epoch != 0 {
		return fmt.Sprintf("%d:%s-%s", *epoch, version, release)
	}
	return fmt.Sprintf("%s-%s", version, release)
}

// sourceNameFromSourceRPM extracts the source package name from a SourceRpm
// tag such as "binutils-2.41-1.el9.src.rpm". The filename is always
// "{name}-{version}-{release}.src.rpm" and neither version nor release may
// contain a dash, so stripping the last two dash-separated fields is exact
// even when the name itself contains dashes ("device-mapper-multipath").
//
// This is the only per-package source signal an RPM database carries:
// go-rpmdb's PackageInfo does not decode RPMTAG_GROUP, which RHEL deprecated
// in any case.
func sourceNameFromSourceRPM(srcRPM string) string {
	const suffix = ".src.rpm"
	if !strings.HasSuffix(srcRPM, suffix) {
		return ""
	}
	base := strings.TrimSuffix(srcRPM, suffix)
	for i := 0; i < 2; i++ {
		dash := strings.LastIndexByte(base, '-')
		if dash <= 0 {
			return ""
		}
		base = base[:dash]
	}
	return base
}

// detectRPMEcosystem reads <scanPath>/etc/os-release to determine the ecosystem name
// in the format required by vuln-api: "<Distro>:<MajorVersion>" (e.g., "AlmaLinux:9").
//
// Rocky Linux is "Rocky Linux:" + major, not "Rocky:" + major: heretix-api's OSV data
// stores it under the ecosystem name OSV itself publishes, "Rocky Linux:N" — a bare
// "Rocky:" prefix never matches any row there (found 2026-09-01 investigating why
// heretix-cli returned zero results for Rocky Linux packages).
//
// Oracle Linux is "Oracle Linux:" + major again, not the bare "oracle-linux" this
// returned from 750b4ee (2026) until 2026-09-01: heretix-api's AdvisoryAffectedProduct
// rows are looked up by (product, vendor) with vendor carrying no version at all
// ("red-hat", "oracle-linux"), so a query against one major release's data was
// silently compared against every other release's fix versions too — an unrelated
// EL10 fix numerically higher than the installed EL9 version reads as "not yet
// fixed" even when the correct EL9 advisory is long satisfied. heretix-api is
// being changed to key vendor by version (matching how OSV's own ecosystem strings
// already carry version for AlmaLinux/Rocky Linux/Ubuntu/Debian/Alpine); this value
// must carry the major version for that fix to actually take effect. Confirmed via
// heretix-api's own historical alias for this exact form (RPM_ECOSYSTEM_VENDOR's
// "Oracle Linux" entry) that reverting it here is safe against the pre-fix API too.
func detectRPMEcosystem(scanPath string) string {
	id, versionID := parseOSRelease(scanPath)
	major := strings.SplitN(versionID, ".", 2)[0]

	switch id {
	case "almalinux":
		return "AlmaLinux:" + major
	case "rocky":
		return "Rocky Linux:" + major
	case "rhel":
		return "Red Hat:" + major
	case "centos":
		return "CentOS:" + major
	case "ol":
		return "Oracle Linux:" + major
	default:
		return "AlmaLinux:" + major
	}
}

// parseOSRelease reads /etc/os-release (or /usr/lib/os-release as fallback) from the
// given root and returns (ID, VERSION_ID). The fallback handles cases where
// /etc/os-release is a symlink that cannot be resolved after tar extraction.
func parseOSRelease(scanPath string) (id, versionID string) {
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
	if data == nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			v = strings.Trim(v, `"`)
			switch k {
			case "ID":
				id = v
			case "VERSION_ID":
				versionID = v
			}
		}
	}
	return id, versionID
}
