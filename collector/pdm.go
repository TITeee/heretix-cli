package collector

import (
	"bufio"
	"log"
	"regexp"
	"slices"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// pdmRequirement is the name at the start of a requirement in a pdm.lock's dependencies:
//
//	"certifi>=2017.4.17",
//	"urllib3[socks]<3,>=1.21.1; python_version >= \"3.8\"",
var pdmRequirement = regexp.MustCompile(`^["']([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)`)

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// parsePDMLock parses a pdm.lock (TOML) for package versions, dependencies and hashes, line by line
// as PDM writes it. The lock file names each package's groups but not which of them are for
// development, which pyproject.toml says, so none is marked as such.
func parsePDMLock(path string, verbose bool) ([]inventory.Package, error) {
	data, err := safefile.ReadFile(path)
	if err != nil {
		return nil, err
	}

	type pdmEntry struct {
		name, version, integrity string
		depNames                 []string
	}
	key := func(name string) string { return strings.ToLower(pypiSeparators.ReplaceAllString(name, "-")) }

	var entries []pdmEntry
	var cur *pdmEntry // nil outside a [[package]]
	list := ""        // the array being read: "dependencies", "files", another, or none
	flush := func() {
		if cur != nil && cur.name != "" && cur.version != "" {
			entries = append(entries, *cur)
		}
		cur, list = nil, ""
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "[[package]]":
			flush()
			cur = &pdmEntry{}
		case cur == nil || line == "":
		case list != "":
			if line == "]" {
				list = ""
				continue
			}
			switch list {
			case "dependencies":
				if m := pdmRequirement.FindStringSubmatch(line); m != nil && key(m[1]) != key(cur.name) {
					cur.depNames = append(cur.depNames, m[1])
				}
			case "files":
				// {file = "certifi-2024.2.2-py3-none-any.whl", hash = "sha256:..."},
				if cur.integrity == "" {
					cur.integrity = extractUVHash(line)
				}
			}
		case strings.HasPrefix(line, "["): // another table ends the package
			flush()
		default:
			name, value, ok := strings.Cut(line, " = ")
			switch {
			case !ok:
			case value == "[":
				list = name
			case name == "name":
				cur.name = unquoteTOML(value)
			case name == "version":
				cur.version = unquoteTOML(value)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	flush()

	// A package asked for with extras has a second entry, "name[extra]" in effect, which holds what
	// the extra brings in: its dependencies belong to the same package.
	var names []string
	byKey := map[string]*pdmEntry{}
	for _, e := range entries {
		id := key(e.name) + "@" + e.version
		first := byKey[id]
		if first == nil {
			byKey[id] = &e
			names = append(names, id)
			continue
		}
		first.depNames = append(first.depNames, e.depNames...)
	}
	purls := map[string]string{}
	for _, id := range names {
		e := byKey[id]
		purls[key(e.name)] = pypiDepPURL(e.name, e.version)
	}

	var pkgs []inventory.Package
	for _, id := range names {
		e := byKey[id]
		var deps []string
		for _, d := range e.depNames {
			if purl, ok := purls[key(d)]; ok && !slices.Contains(deps, purl) {
				deps = append(deps, purl)
			}
		}
		pkgs = append(pkgs, inventory.Package{
			Name:       e.name,
			Version:    e.version,
			RawVersion: e.version,
			Ecosystem:  "PyPI",
			Source:     "pdm.lock",
			Location:   path,
			// Direct is nil: it is pyproject.toml that says so.
			Deps:      deps,
			Integrity: e.integrity,
		})
	}

	if verbose {
		log.Printf("[pypi] parsed %d packages from %s", len(pkgs), path)
	}
	return pkgs, nil
}
