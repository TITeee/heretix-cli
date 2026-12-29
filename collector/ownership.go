package collector

import (
	"bufio"
	"log"
	"path/filepath"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// osPackageSources are the Package.Source values the OS package collectors
// write. Those packages are what own files; they are never marked themselves.
var osPackageSources = map[string]bool{"rpm": true, "dpkg": true, "apk-db": true}

// markOSManaged sets CategoryOSManaged (and scope=excluded) on every language
// package whose evidence file an OS package owns: the dist-info directory
// python3-urllib3 installed, a jar under /usr/share/java from a maven rpm, the
// /usr/bin/dlv the delve rpm ships. Ownership comes from the package
// databases' own file lists, not from where a path looks like it belongs, so
// a package pip or npm installed next to the distro's — same directory or not
// — is left alone.
//
// Files of an OS package from outside the distributor (docker-ce, jenkins) are
// left alone too: no distributor advisory covers what is inside them.
//
// It is a no-op when scanPath has no OS package database (a project directory).
func markOSManaged(pkgs []inventory.Package, scanPath string, verbose bool) {
	owned := distributorFiles(scanPath, verbose)
	if len(owned) == 0 {
		return
	}
	marked := 0
	for i, p := range pkgs {
		if osPackageSources[p.Source] || p.Category != "" || p.Location == "" {
			continue
		}
		if owned[rootRelative(evidenceFile(p.Location), scanPath)] {
			pkgs[i].Category = inventory.CategoryOSManaged
			pkgs[i].Scope = "excluded"
			marked++
		}
	}
	if verbose {
		log.Printf("[ownership] %d language packages are owned by the distributor's packages", marked)
	}
}

// evidenceFile is the file on disk a Location refers to. A package found in a
// nested archive is located as "outer.jar!/BOOT-INF/lib/inner.jar"; the outer
// archive is the file a package database would list.
func evidenceFile(location string) string {
	if i := strings.Index(location, "!/"); i >= 0 {
		return location[:i]
	}
	return location
}

// rootRelative turns a collected path into the absolute path a package
// database records ("/usr/lib/..."), by removing scanPath when it is an
// extracted rootfs rather than the live filesystem root.
func rootRelative(path, scanPath string) string {
	p := filepath.ToSlash(path)
	if !isFilesystemRoot(scanPath) {
		p = strings.TrimPrefix(p, filepath.ToSlash(filepath.Clean(scanPath)))
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// distributorFiles returns every path an installed rpm, dpkg or apk package of
// the distributor owns, as recorded by its package database under scanPath.
// Packages from outside the distributor are left out (see publisher.go); apk
// records no publisher, so every apk package counts as the distributor's.
func distributorFiles(scanPath string, verbose bool) map[string]bool {
	owners, outside := osFileOwnership(scanPath, verbose)
	owned := make(map[string]bool, len(owners))
	for p, owner := range owners {
		if !outside[owner] || (strings.HasPrefix(owner, "dpkg\x00") && sharedDistPackages(p)) {
			owned[p] = true
		}
	}
	return owned
}

// osFileOwners maps every file the OS packages own to the package that owns
// it, as an ownerKey. A file two packages list (rare: a directory, a shared
// documentation file) keeps the first.
func osFileOwners(scanPath string, verbose bool) map[string]string {
	owners, _ := osFileOwnership(scanPath, verbose)
	return owners
}

// osFileOwnership returns osFileOwners' map and the ownerKeys of the packages
// that come from outside the distributor.
func osFileOwnership(scanPath string, verbose bool) (owners map[string]string, outside map[string]bool) {
	owners = map[string]string{}
	add := func(p, owner string) {
		if p == "" {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if _, dup := owners[p]; !dup {
			owners[p] = owner
		}
		// On a merged-/usr system /lib, /bin, /sbin and /lib64 are symlinks
		// into /usr, and the filesystem walk only ever reaches the /usr side —
		// but a package built before the merge still lists the old path.
		for _, dir := range []string{"/lib/", "/lib64/", "/bin/", "/sbin/"} {
			if strings.HasPrefix(p, dir) {
				if _, dup := owners["/usr"+p]; !dup {
					owners["/usr"+p] = owner
				}
			}
		}
	}
	outside = dpkgOutsidePackages(scanPath, verbose)
	addRPMFiles(scanPath, add, outside, verbose)
	addDpkgFiles(scanPath, add, verbose)
	addAPKFiles(scanPath, add, verbose)
	return owners, outside
}

// ownerKey identifies an installed OS package the way its package database's
// file list does: by source and name, plus the version for rpm, where several
// versions of one name can be installed at once (kernels). It is what
// osFileOwners records and what a Package is looked up by.
func ownerKey(source, name, version string) string {
	if source == "rpm" {
		return source + "\x00" + name + "\x00" + version
	}
	return source + "\x00" + name
}

// addRPMFiles reads the RPM database's file lists, and records in outside the
// packages that come from outside the distributor.
func addRPMFiles(scanPath string, add func(path, owner string), outside map[string]bool, verbose bool) {
	opened, _, err := openRPMDatabase(scanPath, verbose)
	if err != nil {
		if verbose {
			log.Printf("[ownership] rpm database: %v", err)
		}
		return
	}
	if opened == nil {
		return
	}
	defer opened.db.Close()
	entries := opened.entries
	osID, _ := parseOSRelease(scanPath)
	for _, e := range entries {
		owner := ownerKey("rpm", e.Name, rpmEvr(e.Epoch, e.Version, e.Release))
		if rpmFromOutside(osID, e.Vendor) {
			outside[owner] = true
		}
		files, err := e.InstalledFileNames()
		if err != nil {
			continue
		}
		for _, f := range files {
			add(f, owner)
		}
	}
}

// addDpkgFiles reads /var/lib/dpkg/info/<package>[:<arch>].list, one path per
// line, which dpkg keeps for every installed package.
//
// An image extracted onto Windows loses the ":<arch>" lists (NTFS has no ":"
// in file names), so architecture-specific packages' files go unowned there.
// Language libraries are nearly all Architecture: all (python3-*, node-*,
// ruby-*, lib*-java), whose lists carry no suffix.
func addDpkgFiles(scanPath string, add func(path, owner string), verbose bool) {
	lists, _ := filepath.Glob(filepath.Join(scanPath, "var", "lib", "dpkg", "info", "*.list"))
	for _, list := range lists {
		f, err := safefile.Open(list)
		if err != nil {
			if verbose {
				log.Printf("[ownership] %s: %v", list, err)
			}
			continue
		}
		// "libc6:amd64.list" is the package libc6; the architecture is not
		// part of the name the status file (and the Package) carries.
		name, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(list), ".list"), ":")
		owner := ownerKey("dpkg", name, "")
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			add(strings.TrimSpace(scanner.Text()), owner)
		}
		f.Close()
	}
}

// addAPKFiles reads /lib/apk/db/installed, where each package lists its files
// as an "F:<dir>" line followed by one "R:<file>" line per file in it.
func addAPKFiles(scanPath string, add func(path, owner string), verbose bool) {
	f, err := safefile.Open(filepath.Join(scanPath, "lib", "apk", "db", "installed"))
	if err != nil {
		return
	}
	defer f.Close()
	dir, owner := "", ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			dir = ""
			continue
		}
		switch k {
		case "P":
			dir = ""
			owner = ownerKey("apk-db", v, "")
		case "F":
			dir = v
		case "R":
			add(dir+"/"+v, owner)
		}
	}
	if err := scanner.Err(); err != nil && verbose {
		log.Printf("[ownership] read apk database: %v", err)
	}
}
