package collector

import (
	"log"
	"slices"
	"sort"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
)

// uninstallEntry is one subkey of a registry Uninstall key: what an installer
// registers for "Installed apps" (Programs and Features).
type uninstallEntry struct {
	Key             string // the subkey's full path, for the package's Location
	DisplayName     string
	DisplayVersion  string
	Publisher       string
	ParentKeyName   string // set on an update of another program
	ReleaseType     string // "Security Update", "Hotfix", ... on an update
	SystemComponent bool   // hidden from Installed apps by its installer
	InstalledFor    string // allUsers, or the account it is registered for
}

// allUsers is InstalledFor of a program registered for the whole machine. An
// account name has a backslash or is a profile directory's name.
const allUsers = "All users"

// installedPrograms turns the Uninstall entries into packages of
// CategoryInstalledProgram: what "Installed apps" shows, without the updates
// of a program and the parts its installer hides. Names and versions stay as
// Windows has them ("7-Zip 24.08 (x64)"). They are listed, never checked: the
// names are free text that no vulnerability source uses, so a lookup would
// find nothing and read as "no vulnerabilities". The same program registered
// more than once (two views, several users) is one package that names whom it
// is installed for, all users first.
func installedPrograms(entries []uninstallEntry) []inventory.Package {
	seen := map[string]int{}
	var pkgs []inventory.Package
	for _, e := range entries {
		name, version := strings.TrimSpace(e.DisplayName), strings.TrimSpace(e.DisplayVersion)
		if name == "" || e.SystemComponent || e.ParentKeyName != "" || e.ReleaseType != "" {
			continue
		}
		id := name + "\t" + version
		if i, ok := seen[id]; ok {
			if e.InstalledFor != "" && !slices.Contains(pkgs[i].InstalledFor, e.InstalledFor) {
				pkgs[i].InstalledFor = append(pkgs[i].InstalledFor, e.InstalledFor)
			}
			continue
		}
		seen[id] = len(pkgs)
		var installedFor []string
		if e.InstalledFor != "" {
			installedFor = []string{e.InstalledFor}
		}
		pkgs = append(pkgs, inventory.Package{
			Name: name, Version: version, RawVersion: version,
			Source: inventory.SourceInstalledProgram, Location: e.Key,
			Supplier: strings.TrimSpace(e.Publisher),
			Category: inventory.CategoryInstalledProgram, Scope: "excluded",
			InstalledFor: installedFor,
		})
	}
	for _, p := range pkgs {
		sort.Slice(p.InstalledFor, func(i, j int) bool {
			a, b := p.InstalledFor[i], p.InstalledFor[j]
			if (a == allUsers) != (b == allUsers) {
				return a == allUsers
			}
			return a < b
		})
	}
	sort.SliceStable(pkgs, func(i, j int) bool {
		return strings.ToLower(pkgs[i].Name) < strings.ToLower(pkgs[j].Name)
	})
	return pkgs
}

// programList is the installed programs of the host. Best effort: nothing is
// checked by them.
func (h windowsHost) programList(verbose bool) []inventory.Package {
	entries, unread, err := h.programs()
	if err != nil {
		log.Printf("Warning: the installed programs could not be read, so they are not listed: %v", err)
		return nil
	}
	if len(unread) > 0 {
		log.Printf("Warning: %d user profile(s) could not be read, so programs installed only for those users are not listed. "+
			"Run as administrator to read them", len(unread))
		if verbose {
			for _, err := range unread {
				log.Printf("[windows] profile not read: %v", err)
			}
		}
	}
	pkgs := installedPrograms(entries)
	if verbose {
		log.Printf("[windows] %d installed programs listed, from %d registry entries", len(pkgs), len(entries))
	}
	return pkgs
}

// splitPrograms takes the installed programs out of a collector's packages.
func splitPrograms(pkgs []inventory.Package) (rest, programs []inventory.Package) {
	for _, p := range pkgs {
		if p.Category == inventory.CategoryInstalledProgram {
			programs = append(programs, p)
		} else {
			rest = append(rest, p)
		}
	}
	return rest, programs
}
