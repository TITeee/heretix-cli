package collector

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// npmLocks is what the lock files of a scan list, by the directory each is in: name@version.
// A lock file nothing could be read from (empty, damaged) is not in it.
type npmLocks map[string]map[string]bool

func (l npmLocks) add(dir string, pkgs []inventory.Package) {
	if len(pkgs) == 0 {
		return
	}
	if l[dir] == nil {
		l[dir] = make(map[string]bool, len(pkgs))
	}
	for _, p := range pkgs {
		l[dir][p.Name+"@"+p.Version] = true
	}
}

// lists reports whether a lock file in dir or a directory above it, up to scanPath, lists the package.
func (l npmLocks) lists(dir, scanPath, name, version string) bool {
	if len(l) == 0 {
		return false
	}
	for {
		if l[dir][name+"@"+version] {
			return true
		}
		parent := filepath.Dir(dir)
		if dir == scanPath || parent == dir {
			return false
		}
		dir = parent
	}
}

// collectInstalledNPM reads the packages installed in node_modules directories that no lock file
// describes: what "npm install -g" put there, npm's own dependencies (which every Node.js image
// has), an application copied without its lock file.
//
// A node_modules next to a lock file is left to that file, which also knows which packages are
// for development only. Next to means in the same directory: a lock file higher up can be another
// project's, so it only takes away the packages it lists itself (an npm workspace's member has
// its own node_modules and shares the lock file at the top).
func collectInstalledNPM(nodeModules []string, locks npmLocks, scanPath string, verbose bool) []inventory.Package {
	scanPath = filepath.Clean(scanPath)
	var pkgs []inventory.Package
	for _, dir := range nodeModules {
		project := filepath.Dir(dir)
		if locks[project] != nil {
			continue
		}
		for _, p := range readNodeModules(dir) {
			if !locks.lists(project, scanPath, p.Name, p.Version) {
				pkgs = append(pkgs, p)
			}
		}
	}
	if verbose && len(pkgs) > 0 {
		log.Printf("[npm] read %d installed packages from node_modules without a lock file", len(pkgs))
	}
	return pkgs
}

// readNodeModules reads the packages of a node_modules directory, and of the node_modules inside
// each. Links are not followed: they lead to pnpm's store, which is read on its own, to a
// workspace's own source, or anywhere at all.
func readNodeModules(dir string) []inventory.Package {
	var pkgs []inventory.Package
	pending := []string{dir}
	for len(pending) > 0 {
		dir := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for _, pkgDir := range installedPackageDirs(dir) {
			if p, ok := readInstalledNPM(filepath.Join(pkgDir, "package.json")); ok {
				pkgs = append(pkgs, p)
			}
			nested := filepath.Join(pkgDir, "node_modules")
			if info, err := os.Lstat(nested); err == nil && info.IsDir() {
				pending = append(pending, nested)
			}
		}
	}
	return pkgs
}

// installedPackageDirs lists the package directories of a node_modules: <name> and @<scope>/<name>.
// Those starting with "." are the package managers' own (.bin, .cache, .pnpm).
func installedPackageDirs(dir string) []string {
	var dirs []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if !strings.HasPrefix(e.Name(), "@") {
			dirs = append(dirs, path)
			continue
		}
		scoped, _ := os.ReadDir(path)
		for _, s := range scoped {
			if s.IsDir() && !strings.HasPrefix(s.Name(), ".") {
				dirs = append(dirs, filepath.Join(path, s.Name()))
			}
		}
	}
	return dirs
}

// What the npm registry accepts, old names with capitals included. A package.json says anything
// its author likes, and a name or version of another shape is no package of the registry.
var (
	npmName    = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*$`)
	npmVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
)

const (
	maxNPMName    = 214
	maxNPMVersion = 256
)

// readInstalledNPM reads the package.json of an installed package. The name is the one written
// there, not the directory's: a package installed under an alias is found by its real name.
func readInstalledNPM(path string) (inventory.Package, bool) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return inventory.Package{}, false
	}
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return inventory.Package{}, false
	}
	version := strings.TrimPrefix(strings.TrimSpace(manifest.Version), "v")
	if len(manifest.Name) > maxNPMName || len(version) > maxNPMVersion ||
		!npmName.MatchString(manifest.Name) || !npmVersion.MatchString(version) {
		return inventory.Package{}, false
	}
	return inventory.Package{
		Name:       manifest.Name,
		Version:    version,
		RawVersion: manifest.Version,
		Ecosystem:  "npm",
		Source:     "node_modules",
		Location:   path,
		License:    npmLicense(data),
	}, true
}
