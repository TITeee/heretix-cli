package collector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// NPMCollector collects npm packages from lock files, from node_modules without one, and from global npm.
type NPMCollector struct{}

func (c *NPMCollector) Name() string { return "npm" }

func (c *NPMCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	var pkgs []inventory.Package
	found := false
	locks := npmLocks{}
	var nodeModules, bunLocks []string

	err := filepath.WalkDir(scanPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != scanPath && (d.Name() == ".git" || skipWalkDir(path, scanPath)) {
				return fs.SkipDir
			}
			if d.Name() == "node_modules" {
				// Read after the walk: whether a lock file is next to it is known only then.
				nodeModules = append(nodeModules, path)
				if path != scanPath {
					return fs.SkipDir
				}
			}
			return nil
		}

		switch d.Name() {
		case "package-lock.json", "npm-shrinkwrap.json":
			if d.Name() == "package-lock.json" && besideShrinkwrap(path) {
				return nil
			}
			p, err := parsePackageLock(path, verbose)
			if err != nil {
				noteUnread(verbose, "npm", path, err)
				return nil
			}
			pkgs = append(pkgs, p...)
			locks.add(filepath.Dir(path), p)
			found = true

		case "yarn.lock":
			p, err := parseYarnLock(path, verbose)
			if err != nil {
				noteUnread(verbose, "npm", path, err)
				return nil
			}
			pkgs = append(pkgs, p...)
			locks.add(filepath.Dir(path), p)
			found = true

		case "pnpm-lock.yaml":
			p, err := parsePnpmLock(path, verbose)
			if err != nil {
				noteUnread(verbose, "npm", path, err)
				return nil
			}
			pkgs = append(pkgs, p...)
			locks.add(filepath.Dir(path), p)
			found = true

		case "bun.lock", "bun.lockb":
			bunLocks = append(bunLocks, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", scanPath, err)
	}

	// Also scan pnpm virtual stores (node_modules/.pnpm/) which exist even when
	// pnpm-lock.yaml is absent from the image (e.g. multi-stage Docker builds).
	pnpmPkgs, err := findPnpmVirtualStorePackages(scanPath, verbose)
	if err == nil && len(pnpmPkgs) > 0 {
		pkgs = append(pkgs, pnpmPkgs...)
		found = true
	}

	installed := collectInstalledNPM(nodeModules, locks, scanPath, verbose)
	noteBunLocks(bunLocks, nodeModules, locks)
	pkgs = append(pkgs, installed...)

	// Fallback to global package managers. Skipped for container image scans
	// (isContainer) and for any scan not rooted at the live filesystem's root:
	// "npm"/"pnpm" here always query this host's own global environment,
	// regardless of scanPath, so a hit outside a whole-system scan would
	// misattribute the host's globally installed packages to whatever
	// narrower path was actually being scanned.
	if !found && !isContainer && isFilesystemRoot(scanPath) {
		// Not when node_modules were read: npm's global packages are among them, with where
		// they are, which tells a distribution's own npm from an installed one.
		if len(installed) == 0 {
			p, err := npmGlobalFallback(verbose)
			if err != nil {
				if verbose {
					log.Printf("[npm] global fallback failed: %v", err)
				}
			} else {
				pkgs = append(pkgs, p...)
			}
		}

		p, err := pnpmGlobalFallback(verbose)
		if err != nil {
			if verbose {
				log.Printf("[npm] pnpm global fallback failed: %v", err)
			}
		} else {
			pkgs = append(pkgs, p...)
		}
	}

	if verbose {
		log.Printf("[npm] collected %d packages", len(pkgs))
	}
	return pkgs, nil
}

// besideShrinkwrap reports whether an npm-shrinkwrap.json is next to a package-lock.json: npm then
// goes by that one and ignores the other.
func besideShrinkwrap(lock string) bool {
	info, err := os.Stat(filepath.Join(filepath.Dir(lock), "npm-shrinkwrap.json"))
	return err == nil && info.Mode().IsRegular()
}

// noteBunLocks says which projects have only Bun's lock file, which is not read: neither a lock
// file that is, nor the packages installed in a node_modules.
func noteBunLocks(bunLocks, nodeModules []string, locks npmLocks) {
	told := map[string]bool{}
	for _, path := range bunLocks {
		dir := filepath.Dir(path)
		if told[dir] || locks[dir] != nil || slices.Contains(nodeModules, filepath.Join(dir, "node_modules")) {
			continue
		}
		told[dir] = true // bun.lock and the older bun.lockb side by side
		noteUnsupported(path)
	}
}

// parsePackageLock parses a package-lock.json or npm-shrinkwrap.json, which is the same but for its
// name (v2/v3 format with "packages" key).
// It uses a two-pass approach to resolve dependency names to PURLs:
//
//	Pass 1 – build a name→version map from all packages entries.
//	Pass 2 – build Package structs with Direct and Deps populated.
func parsePackageLock(path string, verbose bool) ([]inventory.Package, error) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var lockfile struct {
		Packages     map[string]packageLockEntry `json:"packages"`
		Dependencies map[string]packageLockDep   `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lockfile); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}

	var pkgs []inventory.Package

	// v2/v3 format: "packages" field
	if len(lockfile.Packages) > 0 {
		// Pass 1: build installed name→PURL lookup (first occurrence wins for multi-version packages)
		namePURL := make(map[string]string, len(lockfile.Packages))
		for key, entry := range lockfile.Packages {
			if key == "" || entry.Version == "" {
				continue
			}
			name := pkgNameFromPath(key)
			if _, exists := namePURL[name]; !exists {
				namePURL[name] = npmDepPURL(entry.packageName(name), entry.Version)
			}
		}

		// Collect direct dependency names from the root package entry
		directSet := make(map[string]bool)
		if root, ok := lockfile.Packages[""]; ok {
			for name := range root.Dependencies {
				directSet[name] = true
			}
			for name := range root.DevDependencies {
				directSet[name] = true
			}
		}

		// Pass 2: build packages with Direct and Deps
		lockfileDir := filepath.Dir(path)
		for key, entry := range lockfile.Packages {
			if key == "" || entry.Version == "" {
				continue
			}
			name := pkgNameFromPath(key)
			if name == "" {
				continue
			}

			isDirect := directSet[name]

			// Resolve requires → PURLs (best-effort; unresolved names are skipped)
			var deps []string
			for depName := range entry.Requires {
				if purl, ok := namePURL[depName]; ok {
					deps = append(deps, purl)
				}
			}

			scope := ""
			if entry.Dev {
				scope = "excluded"
			}

			pkgs = append(pkgs, inventory.Package{
				Name:       entry.packageName(name),
				Version:    entry.Version,
				RawVersion: entry.Version,
				Ecosystem:  "npm",
				Source:     filepath.Base(path), // or npm-shrinkwrap.json
				Location:   path,
				Direct:     inventory.BoolPtr(isDirect),
				Deps:       deps,
				Integrity:  entry.Integrity,
				License:    readNodeModuleLicense(lockfileDir, name),
				Scope:      scope,
			})
		}
	} else if len(lockfile.Dependencies) > 0 {
		// v1 format: "dependencies" field (no Deps extraction, Direct unknown)
		pkgs = append(pkgs, flattenDeps("", lockfile.Dependencies, path)...)
	}

	if verbose {
		log.Printf("[npm] parsed %d packages from %s", len(pkgs), path)
	}
	return pkgs, nil
}

// pkgNameFromPath strips "node_modules/" prefixes from a package-lock.json path key.
// "node_modules/foo"                       → "foo"
// "node_modules/@scope/foo"                → "@scope/foo"
// "node_modules/bar/node_modules/baz"      → "baz"  (take the last component)
func pkgNameFromPath(key string) string {
	name := key
	for strings.Contains(name, "node_modules/") {
		idx := strings.LastIndex(name, "node_modules/")
		name = name[idx+len("node_modules/"):]
	}
	return name
}

// npmDepPURL generates a PURL for an npm dependency.
// Scoped packages (@scope/name) are percent-encoded as per the PURL spec.
func npmDepPURL(name, version string) string {
	if strings.HasPrefix(name, "@") {
		if parts := strings.SplitN(name[1:], "/", 2); len(parts) == 2 {
			return fmt.Sprintf("pkg:npm/%%40%s/%s@%s", parts[0], parts[1], version)
		}
	}
	return fmt.Sprintf("pkg:npm/%s@%s", name, version)
}

type packageLockEntry struct {
	Name            string            `json:"name"` // only when it differs from the directory: an alias, or a workspace
	Version         string            `json:"version"`
	Integrity       string            `json:"integrity"`
	Requires        map[string]string `json:"requires"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
	Dev             bool              `json:"dev"` // true when only reachable via devDependencies (npm computes this itself)
}

// packageName is the package's own name, the one advisories use. It is not the directory's
// (installed) for an alias: "node_modules/string-width-cjs" can hold string-width.
func (e packageLockEntry) packageName(installed string) string {
	if e.Name != "" {
		return e.Name
	}
	return installed
}

type packageLockDep struct {
	Version      string                    `json:"version"`
	Dependencies map[string]packageLockDep `json:"dependencies"`
}

// flattenDeps recursively extracts packages from v1 dependencies tree.
func flattenDeps(prefix string, deps map[string]packageLockDep, location string) []inventory.Package {
	var pkgs []inventory.Package
	for name, dep := range deps {
		if dep.Version != "" {
			pkgName, version := name, dep.Version
			if realName, realVersion, ok := npmAliasTarget(version); ok {
				pkgName, version = realName, realVersion
			}
			pkgs = append(pkgs, inventory.Package{
				Name:       pkgName,
				Version:    version,
				RawVersion: version,
				Ecosystem:  "npm",
				Source:     filepath.Base(location),
				Location:   location,
			})
		}
		if len(dep.Dependencies) > 0 {
			pkgs = append(pkgs, flattenDeps(name+"/", dep.Dependencies, location)...)
		}
	}
	return pkgs
}

// parseYarnLock parses a yarn.lock file for package versions. Yarn 1 writes a format of its own:
//
//	"@babel/core@^7.0.0", "@babel/core@^7.1.0":
//	  version "7.8.3"
//
// and Yarn 2 and later ("Berry") YAML, with the package that was resolved spelled out:
//
//	"@babel/core@npm:^7.0.0, @babel/core@npm:^7.1.0":
//	  version: 7.8.3
//	  resolution: "@babel/core@npm:7.8.3"
//
// An entry may be installed under another name ("string-width-cjs@npm:string-width@^4.2.0"):
// it is reported as the package it really is, the one advisories name. The project's own
// workspaces and linked directories are not packages from a registry and are left out.
func parseYarnLock(path string, verbose bool) ([]inventory.Package, error) {
	f, err := safefile.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var pkgs []inventory.Package
	seen := make(map[string]bool)
	lockfileDir := filepath.Dir(path)
	entries, read := 0, 0

	var name, version string
	local := false
	flush := func() {
		if name != "" && version != "" {
			read++
			// A patched package has an entry beside the original's, with the same version.
			if key := name + "@" + version; !local && !seen[key] {
				seen[key] = true
				pkgs = append(pkgs, inventory.Package{
					Name:       name,
					Version:    version,
					RawVersion: version,
					Ecosystem:  "npm",
					Source:     "yarn.lock",
					Location:   path,
					License:    readNodeModuleLicense(lockfileDir, name),
				})
			}
		}
		name, version, local = "", "", false
	}

	scanner := bufio.NewScanner(f)
	// An entry's header lists every range that led to it on one line.
	scanner.Buffer(make([]byte, 0, 64*1024), yarnLockMaxLine)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), " \t\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			flush()
			if strings.HasSuffix(line, ":") && strings.Contains(line, "@") {
				entries++
				name, _, local = parseYarnDescriptor(firstYarnDescriptor(strings.TrimSuffix(line, ":")))
			}
			continue
		}
		// The entry's own fields are indented by two spaces, its dependencies by four.
		if name == "" || strings.HasPrefix(line, "   ") {
			continue
		}
		field := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(field, "version ") || strings.HasPrefix(field, "version: "):
			version = strings.Trim(strings.TrimSpace(field[len("version "):]), `"`)
		case strings.HasPrefix(field, "resolution: "):
			resolved, _, isLocal := parseYarnDescriptor(strings.Trim(field[len("resolution: "):], `"`))
			if resolved != "" {
				name = resolved
			}
			local = local || isLocal
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read yarn.lock: %w", err)
	}
	// Said without --verbose: a format this parser does not know would otherwise look like a
	// project without dependencies.
	if read < entries {
		log.Printf("Warning: %d of %d entries in %s could not be read, so those packages are not listed", entries-read, entries, path)
	}

	if verbose {
		log.Printf("[npm] parsed %d packages from %s", len(pkgs), path)
	}
	return pkgs, nil
}

// yarnLockMaxLine is the longest line parseYarnLock reads.
const yarnLockMaxLine = 4 * 1024 * 1024

// firstYarnDescriptor returns the first "name@range" of an entry's header. All of them
// resolved to the same package. Yarn 1 quotes each one that needs it
// ("a@^1 || ^2", a@^3), Yarn 2 and later the whole list ("a@npm:^1, a@npm:^2").
func firstYarnDescriptor(header string) string {
	if rest, ok := strings.CutPrefix(header, `"`); ok {
		header, _, _ = strings.Cut(rest, `"`)
	}
	first, _, _ := strings.Cut(header, ", ")
	return first
}

// parseYarnDescriptor splits "name@range" (or "name@reference") into the package's name and
// what follows it. An alias ("cjs@npm:real@^1.0.0") gives the real package's name. local is
// true for a directory of the project itself rather than a package from a registry.
func parseYarnDescriptor(d string) (name, rng string, local bool) {
	// A scope's own "@" is the first character.
	idx := strings.Index(d, "@")
	if idx == 0 {
		if next := strings.Index(d[1:], "@"); next >= 0 {
			idx = next + 1
		}
	}
	if idx <= 0 {
		return "", "", false
	}
	name, rng = d[:idx], d[idx+1:]
	if realName, realRange, ok := npmAliasTarget(rng); ok {
		return realName, realRange, false
	}
	for _, protocol := range []string{"workspace:", "link:", "portal:"} {
		if strings.HasPrefix(rng, protocol) {
			return name, rng, true
		}
	}
	return name, rng, false
}

// npmAliasTarget splits the target of an aliased dependency ("npm:string-width@^4.2.0") into
// the real package's name and what follows it. ok is false for anything else, a plain
// "npm:^4.2.0" included.
func npmAliasTarget(spec string) (name, version string, ok bool) {
	target, found := strings.CutPrefix(spec, "npm:")
	if !found {
		return "", "", false
	}
	at := strings.LastIndex(target, "@")
	if at <= 0 {
		return "", "", false
	}
	return target[:at], target[at+1:], true
}

// parsePnpmLock parses a pnpm-lock.yaml file (v5/v6/v9 formats).
// It reads the "importers:" section to collect direct dependency names,
// then reads the "packages:" section for all resolved packages.
func parsePnpmLock(path string, verbose bool) ([]inventory.Package, error) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return nil, err
	}

	directSet, prodRootKeys := parsePnpmImporters(string(data))
	snapshotDeps := parsePnpmSnapshots(string(data))

	// lockfileVersion 9 has the dependency graph, from which a dev-only package is one that no
	// production dependency reaches. Earlier versions mark such a package themselves
	// ("dev: true", read below). A package not known to be dev-only counts as production: one
	// wrongly excluded is never checked, and nothing says so.
	prodReachable, knowsProdScope := computeProdReachable(prodRootKeys, snapshotDeps)

	// State machine: track current package entry to capture integrity alongside name/version.
	type pnpmEntry struct {
		name      string
		version   string
		integrity string
		dev       bool
		directory bool // a directory of the project itself, not a package
	}
	var cur pnpmEntry
	var pkgs []inventory.Package
	inPackages := false
	major := pnpmLockfileMajor(string(data))
	slashKeys := major < 6
	namesInFields := major < 9
	entries, read := 0, 0

	lockfileDir := filepath.Dir(path)
	flushPnpm := func() {
		if cur.directory {
			read++
		} else if cur.name != "" && cur.version != "" {
			read++
			key := cur.name + "@" + cur.version
			// Unknown when the lockfile lists its direct dependencies in a way not read here.
			var direct *bool
			if len(directSet) > 0 {
				direct = inventory.BoolPtr(directSet[cur.name])
			}
			deps := snapshotDeps[key]
			scope := ""
			if cur.dev || knowsProdScope && !prodReachable[key] {
				scope = "excluded"
			}
			pkgs = append(pkgs, inventory.Package{
				Name:       cur.name,
				Version:    cur.version,
				RawVersion: cur.version,
				Ecosystem:  "npm",
				Source:     "pnpm-lock.yaml",
				Location:   path,
				Direct:     direct,
				Integrity:  cur.integrity,
				Deps:       deps,
				License:    readNodeModuleLicense(lockfileDir, cur.name),
				Scope:      scope,
			})
		}
		cur = pnpmEntry{}
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()

		// Top-level section header (no leading whitespace)
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if trimmedLine := strings.TrimSpace(line); trimmedLine != "" {
				if inPackages {
					flushPnpm()
				}
				inPackages = trimmedLine == "packages:"
			}
			continue
		}

		if !inPackages {
			continue
		}

		// Package key lines: indented with exactly 2 spaces, end with ":"
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			trimmed := strings.TrimSpace(line)
			if key, ok := strings.CutSuffix(trimmed, ":"); ok && namesInFields {
				key = strings.Trim(key, `'"`)
				if slashKeys || !strings.HasPrefix(key, "/") {
					flushPnpm()
					entries++
					if slashKeys {
						cur.name, cur.version = parsePnpmSlashKey(key)
					}
					continue
				}
			}
			if strings.HasSuffix(trimmed, ":") && strings.Contains(trimmed, "@") {
				flushPnpm()
				entries++
				key := strings.TrimSuffix(trimmed, ":")
				key = strings.Trim(key, "'")
				key = strings.TrimPrefix(key, "/")
				if idx := strings.Index(key, "("); idx > 0 {
					key = key[:idx]
				}
				if idx := strings.LastIndex(key, "@"); idx > 0 {
					cur.name = key[:idx]
					cur.version = key[idx+1:]
				}
			}
			continue
		}

		// Property lines: indented with 4 spaces inside a package block
		if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") && (cur.name != "" || namesInFields) {
			trimmed := strings.TrimSpace(line)
			// A package from git or a tarball has no name and version in its key, but as fields.
			if namesInFields {
				if strings.HasPrefix(trimmed, "resolution: {") && strings.Contains(trimmed, "type: directory") {
					cur.directory = true
				}
				if v, ok := strings.CutPrefix(trimmed, "name: "); ok {
					cur.name = strings.Trim(v, `'"`)
				} else if v, ok := strings.CutPrefix(trimmed, "version: "); ok {
					cur.version = strings.Trim(v, `'"`)
				}
			}
			if trimmed == "dev: true" {
				cur.dev = true
				continue
			}
			// Standalone:  "integrity: sha512-..."
			if strings.HasPrefix(trimmed, "integrity: ") {
				cur.integrity = strings.TrimPrefix(trimmed, "integrity: ")
				continue
			}
			// Inline resolution block:  "resolution: {integrity: sha512-...}"
			if strings.HasPrefix(trimmed, "resolution: {integrity: ") {
				val := strings.TrimPrefix(trimmed, "resolution: {integrity: ")
				val = strings.TrimSuffix(val, "}")
				cur.integrity = val
			}
		}
	}
	flushPnpm()
	if read < entries {
		log.Printf("Warning: %d of %d entries in %s could not be read, so those packages are not listed", entries-read, entries, path)
	}

	if verbose {
		log.Printf("[npm] parsed %d packages from %s", len(pkgs), path)
	}
	return pkgs, scanner.Err()
}

// pnpmLockfileMajor returns the major number of a pnpm-lock.yaml's lockfileVersion, which says
// how it writes a package's key: "/name/1.0.0" in 5.x and below (pnpm 7 and earlier),
// "/name@1.0.0" in 6.x (pnpm 8) and "name@1.0.0" in 9 (pnpm 9 and later), which is also the
// answer when there is none to read.
func pnpmLockfileMajor(content string) int {
	for line := range strings.Lines(content) {
		if v, ok := strings.CutPrefix(line, "lockfileVersion:"); ok {
			major, _, _ := strings.Cut(strings.Trim(strings.TrimSpace(v), `'"`), ".")
			if n, err := strconv.Atoi(major); err == nil {
				return n
			}
		}
	}
	return 9
}

// parsePnpmSlashKey splits a package key of lockfileVersion 5.x:
//
//	/lodash/4.17.21                                  →  lodash, 4.17.21
//	/@babel/core/7.16.0_supports-color@8.1.1         →  @babel/core, 7.16.0
//	registry.example.com/lodash/4.17.21              →  lodash, 4.17.21
//
// Both are "" for a package from elsewhere ("github.com/user/repo/<commit>", "file:x.tgz"),
// whose entry names it in fields of its own.
func parsePnpmSlashKey(key string) (name, version string) {
	_, rest, ok := strings.Cut(key, "/") // the registry's host, empty for the default one
	if !ok {
		return "", ""
	}
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(rest, "@") && len(parts) == 3 {
		name, version = parts[0]+"/"+parts[1], parts[2]
	} else if !strings.HasPrefix(rest, "@") && len(parts) == 2 {
		name, version = parts[0], parts[1]
	}
	version, _, _ = strings.Cut(version, "_") // peer dependencies
	if name == "" || version == "" || version[0] < '0' || version[0] > '9' {
		return "", ""
	}
	return name, version
}

// pnpmResolved returns the "name" and "version" of the package a dependency resolved to. An
// alias names the real package in its version ("string-width-cjs: string-width@4.2.3").
func pnpmResolved(name, version string) (string, string) {
	// From the second character: a scope's own "@" is the first. A URL has a ":" before its "@".
	if len(version) > 1 {
		if at := strings.Index(version[1:], "@") + 1; at > 0 && !strings.Contains(version[:at], ":") {
			return version[:at], version[at+1:]
		}
	}
	return name, version
}

// parsePnpmSnapshots extracts the resolved dependency graph from the "snapshots:" section
// of a pnpm-lock.yaml (v9+). It returns a map of "name@version" to a slice of dependency
// PURLs, nil for a package without any. Optional dependencies are included. Peer-dependency
// suffixes in parentheses are stripped from both keys and values.
//
// Snapshot entry structure:
//
//	snapshots:
//	  '@auth/core@0.41.1':          ← 2-space key (may have peer suffix)
//	    dependencies:               ← 4-space section header
//	      '@panva/hkdf': 1.2.1     ← 6-space dep entry
//	      preact: 10.24.3(...)      ← peer suffix on version — stripped
//	    transitivePeerDependencies: ← ignored
func parsePnpmSnapshots(content string) map[string][]string {
	depsMap := make(map[string][]string)
	inSnapshots := false
	currentKey := ""
	inDeps := false

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()

		// Top-level section header
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if t := strings.TrimSpace(line); t != "" {
				inSnapshots = t == "snapshots:"
				currentKey = ""
				inDeps = false
			}
			continue
		}
		if !inSnapshots {
			continue
		}

		// 2-space indent: snapshot package key
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			t := strings.TrimSpace(line)
			// Keys end with ":" or ": {}" (no-deps shorthand)
			t = strings.TrimSuffix(t, ": {}")
			t = strings.TrimSuffix(t, ":")
			t = strings.TrimSpace(t)
			t = strings.Trim(t, "'\"")
			// Strip peer-dep suffix
			if idx := strings.Index(t, "("); idx > 0 {
				t = t[:idx]
			}
			if strings.Contains(t, "@") {
				currentKey = t
				if _, seen := depsMap[currentKey]; !seen {
					depsMap[currentKey] = nil // known, even without dependencies
				}
			} else {
				currentKey = ""
			}
			inDeps = false
			continue
		}

		if currentKey == "" {
			continue
		}

		// 4-space indent: section headers inside snapshot entry
		if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") {
			t := strings.TrimSpace(line)
			// Optional dependencies are installed in production too. transitivePeerDependencies:
			// and others are not dependencies of this package.
			inDeps = t == "dependencies:" || t == "optionalDependencies:"
			continue
		}

		// 6-space indent: individual dependency entries
		if inDeps && strings.HasPrefix(line, "      ") && !strings.HasPrefix(line, "       ") {
			t := strings.TrimSpace(line)
			colonIdx := strings.Index(t, ": ")
			if colonIdx < 0 {
				continue
			}
			depName := strings.Trim(t[:colonIdx], "'\"")
			depVer := strings.Trim(strings.TrimSpace(t[colonIdx+2:]), "'\"")
			// Strip peer-dep suffix from version: "6.5.11(preact@10.24.3)" → "6.5.11"
			if idx := strings.Index(depVer, "("); idx > 0 {
				depVer = depVer[:idx]
			}
			depVer = strings.TrimSpace(depVer)
			if depName != "" && depVer != "" {
				depsMap[currentKey] = append(depsMap[currentKey], npmDepPURL(pnpmResolved(depName, depVer)))
			}
		}
	}
	return depsMap
}

// parsePnpmImporters extracts direct dependency info from the "importers:" section
// of a pnpm-lock.yaml, which has one importer per project of a workspace, "." being the root.
//
// Returns:
//   - directSet: names of the root's direct dependencies of every kind, used to populate
//     Package.Direct.
//   - prodRootKeys: "name@version" keys (peer-dep suffix stripped) of the production and
//     optional dependencies of every project, any of which may be the one deployed — the
//     roots of what a production-only install contains (see computeProdReachable).
func parsePnpmImporters(content string) (directSet map[string]bool, prodRootKeys []string) {
	directSet = make(map[string]bool)
	inImporters := false
	inRootImporter := false
	section := ""     // "" | "dependencies" | "optionalDependencies" | "devDependencies"
	pendingName := "" // name of the dependency whose "version:" line we're waiting for

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()

		// Top-level section
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if t := strings.TrimSpace(line); t != "" {
				inImporters = t == "importers:"
				inRootImporter = false
				section = ""
				pendingName = ""
			}
			continue
		}
		if !inImporters {
			continue
		}

		// 2-space indent: importer key (e.g. "  .:")
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			t := strings.TrimSpace(line)
			inRootImporter = t == ".:"
			section = ""
			pendingName = ""
			continue
		}

		// 4-space indent: section inside an importer
		if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") {
			t := strings.TrimSpace(line)
			if t == "dependencies:" || t == "optionalDependencies:" || t == "devDependencies:" {
				section = strings.TrimSuffix(t, ":")
			} else {
				section = ""
			}
			pendingName = ""
			continue
		}
		if section == "" {
			continue
		}

		// 6-space indent: individual dependency entry, e.g. "react:"
		if strings.HasPrefix(line, "      ") && !strings.HasPrefix(line, "       ") {
			t := strings.TrimSpace(line)
			// lockfileVersion 5.x has the version on the same line ("react: 17.0.2").
			name, _, _ := strings.Cut(strings.TrimSuffix(t, ":"), ": ")
			name = strings.Trim(name, "'\"")
			pendingName = name
			if name != "" && inRootImporter {
				directSet[name] = true
			}
			continue
		}

		// 8-space indent: "specifier:"/"version:" lines under a dependency entry
		if pendingName != "" && strings.HasPrefix(line, "        ") && !strings.HasPrefix(line, "         ") {
			t := strings.TrimSpace(line)
			if version, ok := strings.CutPrefix(t, "version: "); ok {
				version = strings.Trim(version, "'\"")
				// Strip peer-dep suffix: "4.1.10(@types/node@25.0.8)" → "4.1.10"
				if idx := strings.Index(version, "("); idx > 0 {
					version = version[:idx]
				}
				name, version := pnpmResolved(pendingName, version)
				if inRootImporter {
					directSet[name] = true
				}
				// Another project of the workspace ("link:../ui") is an importer of its own.
				if section != "devDependencies" && !strings.HasPrefix(version, "link:") {
					prodRootKeys = append(prodRootKeys, name+"@"+version)
				}
			}
		}
	}
	return directSet, prodRootKeys
}

// purlToSnapshotKey converts a dependency PURL (as produced by npmDepPURL) back into
// the "name@version" form used as keys in the snapshots dependency graph.
// "pkg:npm/foo@1.2.3" → "foo@1.2.3"; "pkg:npm/%40scope/foo@1.2.3" → "@scope/foo@1.2.3"
func purlToSnapshotKey(purl string) string {
	s := strings.TrimPrefix(purl, "pkg:npm/")
	return strings.ReplaceAll(s, "%40", "@")
}

// computeProdReachable performs a BFS over the snapshots dependency graph starting
// from prodRootKeys, returning the full set of packages reachable from a
// production-only (non-dev) install — i.e. what would survive `pnpm prune --prod`.
//
// known is false when that set cannot be trusted, and nothing may be called dev-only from it:
// the lockfile has no graph (before lockfileVersion 9), declares no production dependency at
// all, or the graph leads to a package it does not describe.
func computeProdReachable(prodRootKeys []string, snapshotDeps map[string][]string) (reachable map[string]bool, known bool) {
	known = len(prodRootKeys) > 0
	reachable = make(map[string]bool, len(prodRootKeys))
	queue := make([]string, 0, len(prodRootKeys))
	for _, k := range prodRootKeys {
		if !reachable[k] {
			reachable[k] = true
			queue = append(queue, k)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if _, described := snapshotDeps[cur]; !described {
			known = false
		}
		for _, depPURL := range snapshotDeps[cur] {
			depKey := purlToSnapshotKey(depPURL)
			if !reachable[depKey] && !strings.Contains(depKey, "@link:") {
				reachable[depKey] = true
				queue = append(queue, depKey)
			}
		}
	}
	return reachable, known
}

// npmGlobalFallback uses npm list -g --json to collect global packages.
func npmGlobalFallback(verbose bool) ([]inventory.Package, error) {
	if _, err := exec.LookPath("npm"); err != nil {
		return nil, fmt.Errorf("npm not found")
	}

	cmd := exec.Command("npm", "list", "-g", "--json", "--depth=0")
	cmd.Dir = noProjectDir()
	out, err := cmd.Output()
	if err != nil {
		// npm list returns exit code 1 if there are peer dep issues, but still outputs JSON
		if out == nil {
			return nil, fmt.Errorf("npm list failed: %w", err)
		}
	}

	var result struct {
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("parse npm output: %w", err)
	}

	// Best-effort: license lookup requires the global node_modules root, which
	// "npm list" doesn't report. A failure here just means License stays empty.
	globalRoot := ""
	rootCmd := exec.Command("npm", "root", "-g")
	rootCmd.Dir = noProjectDir()
	if out, err := rootCmd.Output(); err == nil {
		globalRoot = strings.TrimSpace(string(out))
	}

	var pkgs []inventory.Package
	for name, info := range result.Dependencies {
		var license string
		if globalRoot != "" {
			license = parsePackageJSONLicense(filepath.Join(globalRoot, name, "package.json"))
		}
		pkgs = append(pkgs, inventory.Package{
			Name:       name,
			Version:    info.Version,
			RawVersion: info.Version,
			Ecosystem:  "npm",
			Source:     "npm-global",
			License:    license,
		})
	}

	if verbose {
		log.Printf("[npm] global fallback collected %d packages", len(pkgs))
	}
	return pkgs, nil
}

// pnpmGlobalFallback uses pnpm list -g --json to collect global packages.
func pnpmGlobalFallback(verbose bool) ([]inventory.Package, error) {
	if _, err := exec.LookPath("pnpm"); err != nil {
		return nil, fmt.Errorf("pnpm not found")
	}

	cmd := exec.Command("pnpm", "list", "-g", "--json")
	cmd.Dir = noProjectDir()
	out, err := cmd.Output()
	if err != nil {
		if out == nil {
			return nil, fmt.Errorf("pnpm list failed: %w", err)
		}
	}

	// pnpm list -g --json returns an array of objects
	var results []struct {
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &results); err != nil {
		return nil, fmt.Errorf("parse pnpm output: %w", err)
	}

	// Best-effort: license lookup requires the global node_modules root, which
	// "pnpm list" doesn't report. A failure here just means License stays empty.
	globalRoot := ""
	rootCmd := exec.Command("pnpm", "root", "-g")
	rootCmd.Dir = noProjectDir()
	if out, err := rootCmd.Output(); err == nil {
		globalRoot = strings.TrimSpace(string(out))
	}

	var pkgs []inventory.Package
	for _, result := range results {
		for name, info := range result.Dependencies {
			var license string
			if globalRoot != "" {
				license = parsePackageJSONLicense(filepath.Join(globalRoot, name, "package.json"))
			}
			pkgs = append(pkgs, inventory.Package{
				Name:       name,
				Version:    info.Version,
				RawVersion: info.Version,
				Ecosystem:  "npm",
				Source:     "pnpm-global",
				License:    license,
			})
		}
	}

	if verbose {
		log.Printf("[npm] pnpm global fallback collected %d packages", len(pkgs))
	}
	return pkgs, nil
}

// findPnpmVirtualStorePackages walks scanPath looking for node_modules/.pnpm directories
// and extracts installed packages from the pnpm virtual store layout.
// This handles Docker images where pnpm-lock.yaml was not copied into the final image.
func findPnpmVirtualStorePackages(scanPath string, verbose bool) ([]inventory.Package, error) {
	var pkgs []inventory.Package

	err := filepath.WalkDir(scanPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if path != scanPath && (d.Name() == ".git" || skipWalkDir(path, scanPath)) {
			return fs.SkipDir
		}
		if d.Name() == "node_modules" {
			pnpmStorePath := filepath.Join(path, ".pnpm")
			if _, statErr := os.Stat(pnpmStorePath); statErr == nil {
				p, scanErr := parsePnpmVirtualStore(pnpmStorePath, verbose)
				if scanErr == nil {
					pkgs = append(pkgs, p...)
				} else if verbose {
					log.Printf("[npm] error scanning pnpm virtual store at %s: %v", pnpmStorePath, scanErr)
				}
			}
			return fs.SkipDir
		}
		return nil
	})
	return pkgs, err
}

// parsePnpmVirtualStore reads package entries from a pnpm virtual store directory (.pnpm/).
// pnpm encodes directory names as:
//   - unscoped:  pkg@version  or  pkg@version_peer@peerVer
//   - scoped:    @scope+name@version  (slash encoded as +, peer suffix may follow)
//
// pnpm v9 shortens the version in the directory name when a peer-hash suffix is
// appended (e.g. "1.1." instead of "1.1.10"). The authoritative version is
// always read from the package.json inside the virtual store entry.
//
// Directories pnpm left behind after an update are skipped (pnpmInstalledRecord).
func parsePnpmVirtualStore(pnpmPath string, verbose bool) ([]inventory.Package, error) {
	entries, err := os.ReadDir(pnpmPath)
	if err != nil {
		return nil, err
	}

	record := pnpmInstalledRecord(pnpmPath)
	leftovers := 0
	var pkgs []inventory.Package
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pkgName, dirVersion, ok := parsePnpmStoreEntry(entry.Name())
		if !ok {
			continue
		}

		// Read the authoritative version from the package.json inside the store entry.
		// pnpm v9 truncates the version in the directory name when it appends a peer hash.
		pkgJSONPath := filepath.Join(pnpmPath, entry.Name(), "node_modules", pkgName, "package.json")
		version, err := readPackageJSONVersion(pkgJSONPath)
		if err != nil {
			version = dirVersion // fallback to directory-name version
		} else if pnpmLeftover(record, pkgName, dirVersion, version) {
			leftovers++
			continue
		}

		pkgs = append(pkgs, inventory.Package{
			Name:       pkgName,
			Version:    version,
			RawVersion: entry.Name(),
			Ecosystem:  "npm",
			Source:     "pnpm-virtual-store",
			Location:   pnpmPath,
			License:    parsePackageJSONLicense(pkgJSONPath),
		})
	}

	if verbose {
		log.Printf("[npm] scanned %d packages from pnpm virtual store at %s (%d no longer installed, left out)", len(pkgs), pnpmPath, leftovers)
	}
	return pkgs, nil
}

// readPackageJSONVersion reads the "version" field from a package.json file.
func readPackageJSONVersion(path string) (string, error) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return "", err
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return "", fmt.Errorf("parse %s: %w", path, err)
	}
	if pkg.Version == "" {
		return "", fmt.Errorf("no version in %s", path)
	}
	return pkg.Version, nil
}

// readNodeModuleLicense reads the license from node_modules/{name}/package.json.
// Returns "" when the file does not exist or has no license field.
func readNodeModuleLicense(lockfileDir, pkgName string) string {
	return parsePackageJSONLicense(filepath.Join(lockfileDir, "node_modules", pkgName, "package.json"))
}

// parsePackageJSONLicense reads the license field from a package.json at pkgJSONPath.
// Returns "" when the file does not exist or has no license field.
func parsePackageJSONLicense(pkgJSONPath string) string {
	data, err := safefile.ReadFile(pkgJSONPath)
	if err != nil {
		return ""
	}
	return npmLicense(data)
}

// npmLicense reads the license field of a package.json, "" when it has none.
func npmLicense(data []byte) string {
	var pkg struct {
		License  json.RawMessage `json:"license"`
		Licenses []struct {
			Type string `json:"type"`
		} `json:"licenses"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return ""
	}
	// Standard: "license": "MIT"
	if len(pkg.License) > 0 {
		var s string
		if json.Unmarshal(pkg.License, &s) == nil && s != "" {
			return s
		}
	}
	// Legacy: "licenses": [{"type":"MIT"}]
	if len(pkg.Licenses) > 0 {
		types := make([]string, 0, len(pkg.Licenses))
		for _, l := range pkg.Licenses {
			if l.Type != "" {
				types = append(types, l.Type)
			}
		}
		if len(types) > 0 {
			return strings.Join(types, " OR ")
		}
	}
	return ""
}

// parsePnpmStoreEntry extracts package name and version from a pnpm virtual store
// directory entry name.
//
// The correct "@" separator is the FIRST one that is not the leading "@" of a scoped
// package. Using LastIndex is wrong when the peer-dep suffix contains "@".
//
//	styled-jsx@5.1.6_@babel+core@7.29.0_react@19.2.3  →  styled-jsx, 5.1.6
//	@babel+core@7.29.0                                 →  @babel/core, 7.29.0
//	@babel+core@7.29.0_@types+node@20.0.0              →  @babel/core, 7.29.0
func parsePnpmStoreEntry(entryName string) (name, version string, ok bool) {
	// Locate the "@" that begins the version field.
	// Scoped packages start with "@", so we skip that leading character.
	searchFrom := 0
	if strings.HasPrefix(entryName, "@") {
		searchFrom = 1
	}
	rel := strings.Index(entryName[searchFrom:], "@")
	if rel < 0 {
		return "", "", false
	}
	atIdx := searchFrom + rel

	name = entryName[:atIdx]
	rawVer := entryName[atIdx+1:]

	// Strip peer-dep / patch suffixes: "4.18.2_peer@1.0.0" or "4.18.2(peer@1.0.0)" → "4.18.2"
	if idx := strings.IndexAny(rawVer, "_("); idx > 0 {
		rawVer = rawVer[:idx]
	}

	if name == "" || rawVer == "" {
		return "", "", false
	}

	// pnpm encodes "@scope/name" as "@scope+name" in directory names — restore the slash.
	if strings.HasPrefix(name, "@") {
		if plusIdx := strings.Index(name[1:], "+"); plusIdx >= 0 {
			name = "@" + name[1:plusIdx+1] + "/" + name[plusIdx+2:]
		}
	}

	return name, rawVer, true
}
