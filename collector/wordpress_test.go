package collector

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

func writeWPFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// makeWordPressSite lays out a site the way the official image and a manual
// install do: core under wp-includes, plugins and themes under wp-content.
func makeWordPressSite(t *testing.T, root string) {
	t.Helper()
	writeWPFile(t, filepath.Join(root, "wp-includes", "version.php"), "<?php\n/**\n * WordPress Version\n */\n$wp_version = '6.8.3';\n$wp_db_version = 60421;\n")

	// A plugin in its own directory, main file named after it.
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "akismet", "akismet.php"), `<?php
/**
 * @package Akismet
 */
/*
Plugin Name: Akismet Anti-spam: Spam Protection
Plugin URI: https://akismet.com/
Version: 5.3.1
Requires at least: 5.8
Author: Automattic - Anti-spam Team
License: GPLv2 or later
*/
`)
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "akismet", "class.akismet.php"), "<?php\nclass Akismet {}\n")

	// A main file not named after its directory, and a dependency (WordPress 6.5 and later).
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "woo-addon", "main.php"), "<?php\n/**\n * Plugin Name: Woo Addon\n * Version: 1.2.0\n * Requires Plugins: woocommerce, not-installed\n */\n")
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "woocommerce", "woocommerce.php"), "<?php\n/**\n * Plugin Name: WooCommerce\n * Version: 8.0.0\n * License: GPL-3.0\n */\n")

	// A plugin of one file directly in plugins/.
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "hello.php"), "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/\n")
	// Not a plugin: no header, and a plugin with no version.
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "index.php"), "<?php\n// Silence is golden.\n")
	writeWPFile(t, filepath.Join(root, "wp-content", "plugins", "noversion", "noversion.php"), "<?php\n/* Plugin Name: No Version */\n")

	// A theme, and a child theme of it.
	writeWPFile(t, filepath.Join(root, "wp-content", "themes", "twentytwentyfive", "style.css"), "/*\nTheme Name: Twenty Twenty-Five\nAuthor: the WordPress team\nVersion: 1.3\nLicense: GNU General Public License v2 or later\n*/\n")
	writeWPFile(t, filepath.Join(root, "wp-content", "themes", "my-child", "style.css"), "/*\r\n Theme Name: My Child\r\n Template: twentytwentyfive\r\n Version: 0.1 */\r\n")
}

func byName(pkgs []inventory.Package) map[string]inventory.Package {
	m := make(map[string]inventory.Package, len(pkgs))
	for _, p := range pkgs {
		m[p.Name] = p
	}
	return m
}

func TestWordPressCollector(t *testing.T) {
	scan := t.TempDir()
	site := filepath.Join(scan, "var", "www", "html")
	makeWordPressSite(t, site)

	pkgs, err := (&WordPressCollector{}).Collect(scan, false, false)
	if err != nil {
		t.Fatal(err)
	}
	got := byName(pkgs)

	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{"core:wordpress", "plugin:akismet", "plugin:hello", "plugin:woo-addon", "plugin:woocommerce", "theme:my-child", "theme:twentytwentyfive"}
	if len(names) != len(want) {
		t.Fatalf("packages = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("packages = %v, want %v", names, want)
		}
	}

	for name, version := range map[string]string{
		"core:wordpress": "6.8.3", "plugin:akismet": "5.3.1", "plugin:hello": "1.7.2",
		"plugin:woo-addon": "1.2.0", "theme:twentytwentyfive": "1.3", "theme:my-child": "0.1",
	} {
		p := got[name]
		if p.Version != version {
			t.Errorf("%s version = %q, want %q", name, p.Version, version)
		}
		if p.Ecosystem != "WordPress" || p.Source != "wordpress" {
			t.Errorf("%s ecosystem/source = %q/%q", name, p.Ecosystem, p.Source)
		}
		if p.Direct == nil || !*p.Direct || !p.DepsResolved {
			t.Errorf("%s: want direct and dependencies resolved", name)
		}
	}

	if a := got["plugin:akismet"]; a.License != "GPLv2 or later" || a.Supplier != "Automattic - Anti-spam Team" || a.Location != filepath.Join(site, "wp-content", "plugins", "akismet") {
		t.Errorf("akismet = license %q, supplier %q, location %q", a.License, a.Supplier, a.Location)
	}
	// Only an installed plugin becomes a dependency.
	if deps := got["plugin:woo-addon"].Deps; len(deps) != 1 || deps[0] != "pkg:wordpress/plugin/woocommerce@8.0.0" {
		t.Errorf("woo-addon deps = %v", deps)
	}
	if deps := got["theme:my-child"].Deps; len(deps) != 1 || deps[0] != "pkg:wordpress/theme/twentytwentyfive@1.3" {
		t.Errorf("my-child deps = %v", deps)
	}
	if deps := got["plugin:akismet"].Deps; len(deps) != 0 {
		t.Errorf("akismet deps = %v, want none", deps)
	}
}

func TestWordPressCollectorFindsEverySite(t *testing.T) {
	scan := t.TempDir()
	makeWordPressSite(t, filepath.Join(scan, "srv", "a"))
	makeWordPressSite(t, filepath.Join(scan, "srv", "b", "blog"))
	// Not a site: wp-includes without version.php.
	writeWPFile(t, filepath.Join(scan, "srv", "c", "wp-includes", "load.php"), "<?php\n")

	pkgs, err := (&WordPressCollector{}).Collect(scan, false, false)
	if err != nil {
		t.Fatal(err)
	}
	cores := 0
	for _, p := range pkgs {
		if p.Name == "core:wordpress" {
			cores++
		}
	}
	if cores != 2 {
		t.Errorf("found %d sites, want 2", cores)
	}
}

func TestReadWordPressHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.php")
	// Comment markers before the name, a closing marker after the value, and
	// the name in another case, as get_file_data() accepts.
	writeWPFile(t, path, "<?php /*\n * plugin name: Example\n # Version: 2.0.1 */\n")
	h := readWordPressHeaders(path, []string{"Plugin Name", "Version", "License"})
	if h["Plugin Name"] != "Example" || h["Version"] != "2.0.1" || h["License"] != "" {
		t.Errorf("headers = %v", h)
	}
}
