package collector

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// NuGetCollector collects .NET packages (ecosystem NuGet) from two files:
//
//   - <app>.deps.json, written next to every built or published .NET
//     application, listing the packages it runs with at the versions it was
//     built against. This is what is installed: it is in an image or on a
//     server whether or not the source is. The shared frameworks under the
//     dotnet install (shared/Microsoft.NETCore.App/<version>/) have one too,
//     naming the runtime itself as a package (Microsoft.NETCore.App.Runtime.
//     linux-x64), which is how GitHub's advisories for .NET name it.
//   - packages.lock.json, which NuGet writes into a project's source
//     directory when RestorePackagesWithLockFile is on.
//
// Only libraries of type "package" (and "runtimepack", the runtime a
// self-contained app carries, named without its "runtimepack." prefix) are
// reported; "project" is the application itself or a project it references,
// and "reference" an assembly that came with no package.
type NuGetCollector struct{}

func (c *NuGetCollector) Name() string { return "nuget" }

// NuGetEcosystem is the OSV ecosystem name heretix-api matches these packages in.
const NuGetEcosystem = "NuGet"

const (
	depsJSONSource         = "deps.json"
	nugetLockSource        = "packages.lock.json"
	nugetRuntimePackPrefix = "runtimepack."
)

func (c *NuGetCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	var pkgs []inventory.Package
	err := filepath.WalkDir(scanPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != scanPath && (d.Name() == ".git" || d.Name() == "node_modules" || skipWalkDir(path, scanPath)) {
				return fs.SkipDir
			}
			return nil
		}
		var found []inventory.Package
		var perr error
		switch {
		case strings.HasSuffix(d.Name(), ".deps.json"):
			found, perr = parseDepsJSON(path)
		case d.Name() == "packages.lock.json":
			found, perr = parseNuGetLock(path)
		default:
			return nil
		}
		if perr != nil {
			noteUnread(verbose, "nuget", path, perr)
			return nil
		}
		if verbose {
			log.Printf("[nuget] parsed %d packages from %s", len(found), path)
		}
		pkgs = append(pkgs, found...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", scanPath, err)
	}
	if verbose {
		log.Printf("[nuget] collected %d packages", len(pkgs))
	}
	return pkgs, nil
}

func nugetPURL(name, version string) string {
	return "pkg:nuget/" + name + "@" + version
}

type depsJSONFile struct {
	Targets   map[string]map[string]depsJSONTarget `json:"targets"`
	Libraries map[string]depsJSONLibrary           `json:"libraries"`
}

type depsJSONTarget struct {
	Dependencies map[string]string `json:"dependencies"`
}

type depsJSONLibrary struct {
	Type   string `json:"type"`
	SHA512 string `json:"sha512"`
}

// splitNuGetKey splits a deps.json key "Name/Version".
func splitNuGetKey(key string) (name, version string, ok bool) {
	i := strings.LastIndex(key, "/")
	if i <= 0 || i == len(key)-1 {
		return "", "", false
	}
	return key[:i], key[i+1:], true
}

func parseDepsJSON(path string) ([]inventory.Package, error) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f depsJSONFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	// A library's dependencies are the same in every target that lists it
	// (one per framework, and per runtime identifier for a RID-specific
	// build), so the first that has them is used.
	targetNames := make([]string, 0, len(f.Targets))
	for t := range f.Targets {
		targetNames = append(targetNames, t)
	}
	sort.Strings(targetNames)
	depsOf := map[string]map[string]string{}
	for _, t := range targetNames {
		for key, entry := range f.Targets[t] {
			if _, seen := depsOf[key]; !seen && len(entry.Dependencies) > 0 {
				depsOf[key] = entry.Dependencies
			}
		}
	}

	// Direct: what the application's own project depends on. A shared
	// framework's file has no project, so it says nothing either way.
	var direct map[string]bool
	for key, lib := range f.Libraries {
		if lib.Type == "project" {
			if direct == nil {
				direct = map[string]bool{}
			}
			for name := range depsOf[key] {
				direct[strings.ToLower(name)] = true
			}
		}
	}

	isPackage := func(lib depsJSONLibrary) bool { return lib.Type == "package" || lib.Type == "runtimepack" }

	var pkgs []inventory.Package
	for key, lib := range f.Libraries {
		if !isPackage(lib) {
			continue
		}
		name, version, ok := splitNuGetKey(key)
		if !ok {
			continue
		}
		name = strings.TrimPrefix(name, nugetRuntimePackPrefix)
		var deps []string
		for depName, depVersion := range depsOf[key] {
			// Only to another package: a project it references is not one.
			if isPackage(f.Libraries[depName+"/"+depVersion]) {
				deps = append(deps, nugetPURL(strings.TrimPrefix(depName, nugetRuntimePackPrefix), depVersion))
			}
		}
		sort.Strings(deps)
		p := inventory.Package{
			Name:       name,
			Version:    version,
			RawVersion: version,
			Ecosystem:  NuGetEcosystem,
			Source:     depsJSONSource,
			Location:   path,
			Deps:       deps,
			Integrity:  lib.SHA512,
		}
		if direct != nil {
			p.Direct = inventory.BoolPtr(direct[strings.ToLower(name)])
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

type nugetLockFile struct {
	Version      int                                  `json:"version"`
	Dependencies map[string]map[string]nugetLockEntry `json:"dependencies"`
}

type nugetLockEntry struct {
	Type         string            `json:"type"`
	Resolved     string            `json:"resolved"`
	ContentHash  string            `json:"contentHash"`
	Dependencies map[string]string `json:"dependencies"`
}

func parseNuGetLock(path string) ([]inventory.Package, error) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f nugetLockFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	if f.Dependencies == nil {
		return nil, nil // no lock file of NuGet's, which writes the section even when it is empty
	}

	var pkgs []inventory.Package
	// One section per target framework (and per runtime identifier); the
	// same package in several is merged later by Deduplicate.
	for _, entries := range f.Dependencies {
		resolved := make(map[string]string, len(entries))
		for name, e := range entries {
			resolved[strings.ToLower(name)] = e.Resolved
		}
		for name, e := range entries {
			// "Project" is another project of the same solution.
			if e.Type == "Project" || e.Resolved == "" {
				continue
			}
			var deps []string
			for depName := range e.Dependencies {
				if v := resolved[strings.ToLower(depName)]; v != "" {
					deps = append(deps, nugetPURL(depName, v))
				}
			}
			sort.Strings(deps)
			var integrity string
			if e.ContentHash != "" {
				integrity = "sha512-" + e.ContentHash
			}
			pkgs = append(pkgs, inventory.Package{
				Name:       name,
				Version:    e.Resolved,
				RawVersion: e.Resolved,
				Ecosystem:  NuGetEcosystem,
				Source:     nugetLockSource,
				Location:   path,
				Direct:     inventory.BoolPtr(e.Type == "Direct"),
				Deps:       deps,
				Integrity:  integrity,
			})
		}
	}
	return pkgs, nil
}
