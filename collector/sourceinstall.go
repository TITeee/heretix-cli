package collector

import (
	"bufio"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// RuntimesCollector collects language runtimes installed outside any package
// manager: Node.js, Python and Java unpacked or built from source, as the
// official node, python and eclipse-temurin images install them under
// /usr/local and /opt, and as nvm and pyenv do in a home directory. No package
// database lists them, so without this the runtime itself is never checked.
//
// Each is read from a file its own install writes, never from running it:
//
//	Node.js  <root>/include/node/node_version.h       with <root>/bin/node
//	Python   <root>/include/python3.X/patchlevel.h    with <root>/bin/python3.X
//	Java     <root>/release (JAVA_VERSION)            with <root>/bin/java
//
// The executable has to be there too, so headers alone (node-gyp's cache of
// them, a -devel package's) are not reported as a runtime.
//
// Node.js and Python are named as their heretix-api product catalog entries
// ("Node.js", "Python") with the ecosystem "product", which heretix-api
// searches in NVD and the CVE records. Java is listed with no ecosystem, so it
// is not checked: NVD names only the exact Oracle releases each Java CVE
// affects (21.0.12.1), which an OpenJDK build such as Temurin 21.0.13 never
// matches, so a check would always come back empty. A warning says so.
//
// A runtime that an OS package installed (a distro's nodejs-devel owns
// /usr/include/node/node_version.h) is marked OS-managed afterwards, like any
// language package whose file an OS package owns, and is not checked twice.
type RuntimesCollector struct{}

func (c *RuntimesCollector) Name() string { return "runtimes" }

// ProductEcosystem is the ecosystem heretix-api searches a product found
// outside any package manager in: NVD and the CVE records, by its catalog name.
const ProductEcosystem = "product"

// The Package.Source of each runtime; sbom writes each as its own pkg:generic PURL.
const (
	nodejsInstallSource = "nodejs-install"
	pythonInstallSource = "python-install"
	javaInstallSource   = "java-install"
)

var pythonIncludeDirRe = regexp.MustCompile(`^python3\.\d+$`)

func (c *RuntimesCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	var pkgs []inventory.Package
	report := func(p inventory.Package, err error) {
		if err != nil {
			if verbose {
				log.Printf("[runtimes] %v", err)
			}
			return
		}
		if verbose {
			log.Printf("[runtimes] %s %s at %s", p.Name, p.Version, p.Location)
		}
		pkgs = append(pkgs, p)
	}

	err := filepath.WalkDir(scanPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return fs.SkipDir
			}
			if skipWalkDir(path, scanPath) {
				return fs.SkipDir
			}
			return nil
		}
		dir := filepath.Dir(path)
		switch d.Name() {
		case "node_version.h":
			if filepath.Base(dir) == "node" && filepath.Base(filepath.Dir(dir)) == "include" {
				report(readNodeInstall(filepath.Dir(filepath.Dir(dir)), path))
			}
		case "patchlevel.h":
			if pythonIncludeDirRe.MatchString(filepath.Base(dir)) && filepath.Base(filepath.Dir(dir)) == "include" {
				report(readPythonInstall(filepath.Dir(filepath.Dir(dir)), filepath.Base(dir), path))
			}
		case "release":
			if isExecutable(filepath.Join(dir, "bin", "java")) || isExecutable(filepath.Join(dir, "bin", "java.exe")) {
				report(readJavaInstall(path))
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", scanPath, err)
	}

	if verbose {
		log.Printf("[runtimes] collected %d runtimes", len(pkgs))
	}
	return pkgs, nil
}

// warnUncheckedRuntimes says which runtimes the SBOM lists but nothing checks:
// a Java outside any package manager (see RuntimesCollector). It runs after
// markOSManaged, since a Java an OS package installed is checked through that
// package.
func warnUncheckedRuntimes(pkgs []inventory.Package, scanPath string) {
	for _, p := range pkgs {
		if p.Source == javaInstallSource && p.Category != inventory.CategoryOSManaged {
			log.Printf("Warning: Java %s at %s is listed in the SBOM but not checked for vulnerabilities: "+
				"heretix-api cannot match a Java runtime outside a package manager yet", p.Version, rootRelative(filepath.Dir(p.Location), scanPath))
		}
	}
}

// isExecutable reports whether path is a regular file (followed through a
// symlink when the link resolves).
func isExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

var nodeVersionRe = regexp.MustCompile(`(?m)^#define NODE_(MAJOR|MINOR|PATCH)_VERSION\s+(\d+)\s*$`)

func readNodeInstall(root, header string) (inventory.Package, error) {
	if !isExecutable(filepath.Join(root, "bin", "node")) {
		return inventory.Package{}, fmt.Errorf("%s: no bin/node beside it, not a Node.js install", header)
	}
	data, err := safefile.ReadFile(header)
	if err != nil {
		return inventory.Package{}, err
	}
	parts := map[string]string{}
	for _, m := range nodeVersionRe.FindAllSubmatch(data, -1) {
		parts[string(m[1])] = string(m[2])
	}
	if parts["MAJOR"] == "" || parts["MINOR"] == "" || parts["PATCH"] == "" {
		return inventory.Package{}, fmt.Errorf("%s: no NODE_MAJOR/MINOR/PATCH_VERSION", header)
	}
	return inventory.Package{
		Name:      "Node.js",
		Version:   parts["MAJOR"] + "." + parts["MINOR"] + "." + parts["PATCH"],
		Ecosystem: ProductEcosystem,
		Source:    nodejsInstallSource,
		Location:  header,
		Supplier:  "OpenJS Foundation",
		License:   "MIT",
	}, nil
}

var pyVersionRe = regexp.MustCompile(`(?m)^#define PY_VERSION\s+"([^"]+)"`)

func readPythonInstall(root, includeDir, header string) (inventory.Package, error) {
	if !isExecutable(filepath.Join(root, "bin", includeDir)) {
		return inventory.Package{}, fmt.Errorf("%s: no bin/%s beside it, not a Python install", header, includeDir)
	}
	data, err := safefile.ReadFile(header)
	if err != nil {
		return inventory.Package{}, err
	}
	m := pyVersionRe.FindSubmatch(data)
	if m == nil {
		return inventory.Package{}, fmt.Errorf("%s: no PY_VERSION", header)
	}
	return inventory.Package{
		Name: "Python",
		// A build from a development checkout is marked "3.12.4+"; it is that release.
		Version:   strings.TrimSuffix(string(m[1]), "+"),
		Ecosystem: ProductEcosystem,
		Source:    pythonInstallSource,
		Location:  header,
		Supplier:  "Python Software Foundation",
		License:   "PSF-2.0",
	}, nil
}

func readJavaInstall(release string) (inventory.Package, error) {
	f, err := safefile.Open(release)
	if err != nil {
		return inventory.Package{}, err
	}
	defer f.Close()
	values := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if k, v, ok := strings.Cut(scanner.Text(), "="); ok {
			values[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	if err := scanner.Err(); err != nil {
		return inventory.Package{}, err
	}
	if values["JAVA_VERSION"] == "" {
		return inventory.Package{}, fmt.Errorf("%s: no JAVA_VERSION", release)
	}
	// Named "Java", not "OpenJDK": the same file is in an Oracle JDK, whose
	// IMPLEMENTOR (the supplier here) tells the builds apart.
	return inventory.Package{
		Name:    "Java",
		Version: values["JAVA_VERSION"],
		// No ecosystem: not checked (see RuntimesCollector).
		Source:   javaInstallSource,
		Location: release,
		Supplier: values["IMPLEMENTOR"],
	}, nil
}
