package collector

import (
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// WordPressCollector collects WordPress core, plugins and themes from the
// sites under the scan path.
//
// A site is a directory with wp-includes/version.php. Its core version is
// $wp_version there; its plugins and themes are under wp-content, read the way
// WordPress itself reads them: the header comment of a plugin's main PHP file
// and of a theme's style.css (the first 8 KB, as get_file_data does).
//
// Every installed plugin and theme is reported, active or not: which ones are
// active is in the site's database, which a file scan cannot read, and the
// files of an inactive plugin can still be reached directly.
//
// heretix has its own ecosystem for these, since neither OSV nor PURL has one:
// "WordPress", with the package named after the kind of software and its
// wordpress.org slug, which is the name of its directory (or, for a plugin of
// a single file, of the file):
//
//	core:wordpress   plugin:<slug>   theme:<slug>
//
// written as pkg:wordpress/<kind>/<slug>@<version> in the SBOM. heretix-api
// matches them against the Wordfence feed.
//
// Dependencies are what the headers record: a plugin's "Requires Plugins"
// (WordPress 6.5 and later) and a child theme's "Template", each to the
// package of that slug on the same site when it is installed there.
type WordPressCollector struct{}

func (c *WordPressCollector) Name() string { return "wordpress" }

// WordPressEcosystem is the ecosystem heretix-api matches WordPress software in.
const WordPressEcosystem = "WordPress"

// wordpressSource is inventory.Package.Source of every package this collector
// writes; sbom maps it to the PURL type "wordpress".
const wordpressSource = "wordpress"

func (c *WordPressCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	var pkgs []inventory.Package

	err := filepath.WalkDir(scanPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		switch d.Name() {
		case ".git", "node_modules":
			return fs.SkipDir
		}
		if skipWalkDir(path, scanPath) {
			return fs.SkipDir
		}
		if d.Name() != "wp-includes" {
			return nil
		}
		root := filepath.Dir(path)
		site, err := collectWordPressSite(root)
		if err != nil {
			if verbose {
				log.Printf("[wordpress] %s: %v", root, err)
			}
			return fs.SkipDir
		}
		if verbose {
			log.Printf("[wordpress] site %s: %d packages", root, len(site))
		}
		pkgs = append(pkgs, site...)
		// Nothing else of WordPress's own is under wp-includes.
		return fs.SkipDir
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", scanPath, err)
	}

	if verbose {
		log.Printf("[wordpress] collected %d packages", len(pkgs))
	}
	return pkgs, nil
}

var wpVersionRe = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]+)['"]`)

// collectWordPressSite reads one site: its core, then its plugins and themes.
// An error means root is not a WordPress site (no readable version.php).
func collectWordPressSite(root string) ([]inventory.Package, error) {
	versionFile := filepath.Join(root, "wp-includes", "version.php")
	data, err := safefile.ReadFile(versionFile)
	if err != nil {
		return nil, err
	}
	m := wpVersionRe.FindSubmatch(data)
	if m == nil {
		return nil, fmt.Errorf("no $wp_version in %s", versionFile)
	}

	pkgs := []inventory.Package{wordpressPackage("core", "wordpress", string(m[1]), versionFile, "")}

	content := filepath.Join(root, "wp-content")
	plugins := readWordPressPlugins(filepath.Join(content, "plugins"))
	themes := readWordPressThemes(filepath.Join(content, "themes"))

	pluginPURL := make(map[string]string, len(plugins))
	for _, p := range plugins {
		pluginPURL[p.slug] = wordpressPURL("plugin", p.slug, p.version)
	}
	themePURL := make(map[string]string, len(themes))
	for _, t := range themes {
		themePURL[t.slug] = wordpressPURL("theme", t.slug, t.version)
	}

	for _, p := range plugins {
		pkg := wordpressPackage("plugin", p.slug, p.version, p.location, p.headers["License"])
		pkg.Supplier = p.headers["Author"]
		for _, dep := range splitWordPressList(p.headers["Requires Plugins"]) {
			if purl, ok := pluginPURL[dep]; ok {
				pkg.Deps = append(pkg.Deps, purl)
			}
		}
		pkgs = append(pkgs, pkg)
	}
	for _, t := range themes {
		pkg := wordpressPackage("theme", t.slug, t.version, t.location, t.headers["License"])
		pkg.Supplier = t.headers["Author"]
		if parent := strings.TrimSpace(t.headers["Template"]); parent != "" && parent != t.slug {
			if purl, ok := themePURL[parent]; ok {
				pkg.Deps = append(pkg.Deps, purl)
			}
		}
		pkgs = append(pkgs, pkg)
	}
	return pkgs, nil
}

func wordpressPackage(kind, slug, version, location, license string) inventory.Package {
	return inventory.Package{
		Name:       kind + ":" + slug,
		Version:    version,
		RawVersion: version,
		Ecosystem:  WordPressEcosystem,
		Source:     wordpressSource,
		Location:   location,
		// Each is installed on the site itself; nothing pulls a plugin in.
		Direct:  inventory.BoolPtr(true),
		License: strings.TrimSpace(license),
		// The headers are all WordPress records of what a plugin or theme
		// needs, so none listed means none.
		DepsResolved: true,
	}
}

// wordpressPURL is the PURL sbom.PackagePURL writes for a WordPress package.
func wordpressPURL(kind, slug, version string) string {
	return "pkg:wordpress/" + kind + "/" + slug + "@" + version
}

type wordpressItem struct {
	slug     string
	version  string
	location string
	headers  map[string]string
}

var pluginHeaders = []string{"Plugin Name", "Version", "License", "Author", "Requires Plugins"}
var themeHeaders = []string{"Theme Name", "Version", "License", "Author", "Template"}

// readWordPressPlugins reads the plugins directory as WordPress's
// get_plugins() does: a PHP file directly in it, or one directly in a
// subdirectory of it, whose header names the plugin. A plugin with no
// version is left out, since nothing can be matched without one.
func readWordPressPlugins(dir string) []wordpressItem {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var items []wordpressItem
	for _, e := range entries {
		if e.IsDir() {
			if item, ok := readPluginDir(filepath.Join(dir, e.Name()), e.Name()); ok {
				items = append(items, item)
			}
			continue
		}
		if !strings.HasSuffix(e.Name(), ".php") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		h := readWordPressHeaders(path, pluginHeaders)
		if h["Plugin Name"] == "" || h["Version"] == "" {
			continue
		}
		items = append(items, wordpressItem{slug: strings.TrimSuffix(e.Name(), ".php"), version: h["Version"], location: path, headers: h})
	}
	return items
}

// readPluginDir finds a plugin's main file among the PHP files directly in
// its directory: the one named after the directory when it has a header, or
// else the first in name order that does.
func readPluginDir(dir, slug string) (wordpressItem, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return wordpressItem{}, false
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".php") {
			files = append(files, e.Name())
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i] == slug+".php" && files[j] != slug+".php" })
	for _, f := range files {
		h := readWordPressHeaders(filepath.Join(dir, f), pluginHeaders)
		if h["Plugin Name"] == "" {
			continue
		}
		if h["Version"] == "" {
			return wordpressItem{}, false
		}
		return wordpressItem{slug: slug, version: h["Version"], location: dir, headers: h}, true
	}
	return wordpressItem{}, false
}

// readWordPressThemes reads every directory of the themes directory with a
// style.css that names a theme.
func readWordPressThemes(dir string) []wordpressItem {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var items []wordpressItem
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		themeDir := filepath.Join(dir, e.Name())
		h := readWordPressHeaders(filepath.Join(themeDir, "style.css"), themeHeaders)
		if h["Theme Name"] == "" || h["Version"] == "" {
			continue
		}
		items = append(items, wordpressItem{slug: e.Name(), version: h["Version"], location: themeDir, headers: h})
	}
	return items
}

// wordpressHeaderBytes is how much of a file WordPress reads for its header.
const wordpressHeaderBytes = 8 * 1024

var headerEndRe = regexp.MustCompile(`\s*(?:\*/|\?>).*$`)

// readWordPressHeaders reads the named headers from the start of a file the
// way WordPress's get_file_data() does: a line "Name: value", anywhere in the
// first 8 KB, after optional comment characters, the name case-insensitive.
// A header that is missing is "".
func readWordPressHeaders(path string, names []string) map[string]string {
	out := make(map[string]string, len(names))
	f, err := safefile.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	buf, _ := io.ReadAll(io.LimitReader(f, wordpressHeaderBytes))
	text := strings.ReplaceAll(string(buf), "\r", "\n")
	for _, name := range names {
		re := regexp.MustCompile(`(?mi)^(?:[ \t]*<\?php)?[ \t/*#@]*` + regexp.QuoteMeta(name) + `:(.*)$`)
		if m := re.FindStringSubmatch(text); m != nil {
			out[name] = strings.TrimSpace(headerEndRe.ReplaceAllString(m[1], ""))
		}
	}
	return out
}

// splitWordPressList splits a comma-separated header ("Requires Plugins").
func splitWordPressList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
