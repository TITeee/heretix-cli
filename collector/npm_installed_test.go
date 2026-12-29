package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func manifest(name, version string) string {
	return fmt.Sprintf(`{"name":%q,"version":%q,"license":"MIT"}`, name, version)
}

// npmFound is what the collector reports for an image: "name@version", with " (dev)" for an excluded one.
func npmFound(t *testing.T, root string) []string {
	t.Helper()
	pkgs, err := (&NPMCollector{}).Collect(root, false, true)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range inventory.Deduplicate(pkgs) {
		s := p.Name + "@" + p.Version
		if p.Scope == "excluded" {
			s += " (dev)"
		}
		got = append(got, s)
	}
	slices.Sort(got)
	return got
}

func expectNPM(t *testing.T, root string, want ...string) {
	t.Helper()
	if got := npmFound(t, root); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

const devLock = `{"lockfileVersion":3,"packages":{"":{"name":"app"},
	"node_modules/a":{"version":"1.0.0"},"node_modules/tool":{"version":"2.0.0","dev":true}}}`

func TestInstalledNPMWithoutLockFile(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"usr/local/lib/node_modules/npm/package.json":                                       manifest("npm", "10.9.9"),
		"usr/local/lib/node_modules/npm/node_modules/tar/package.json":                      manifest("tar", "6.2.1"),
		"usr/local/lib/node_modules/npm/node_modules/@sigstore/core/package.json":           manifest("@sigstore/core", "1.1.0"),
		"usr/local/lib/node_modules/npm/node_modules/cacache/node_modules/tar/package.json": manifest("tar", "7.4.3"),
		"usr/local/lib/node_modules/npm/node_modules/tar/dist/commonjs/package.json":        `{"type":"commonjs"}`,
		"usr/local/lib/node_modules/npm/node_modules/tar/test/fixtures/package.json":        manifest("fixture", "1.0.0"),
		"usr/local/lib/node_modules/npm/node_modules/.cache/x/package.json":                 manifest("cached", "1.0.0"),
		"usr/local/lib/node_modules/alias/package.json":                                     manifest("real-name", "3.0.0"),
		"srv/app/package.json": manifest("private-app", "1.0.0"),
	})
	expectNPM(t, root, "@sigstore/core@1.1.0", "npm@10.9.9", "real-name@3.0.0", "tar@6.2.1", "tar@7.4.3")

	pkgs, _ := (&NPMCollector{}).Collect(root, false, true)
	i := slices.IndexFunc(pkgs, func(p inventory.Package) bool { return p.Name == "npm" })
	if p := pkgs[i]; p.License != "MIT" || p.Location != filepath.Join(root, "usr/local/lib/node_modules/npm/package.json") {
		t.Errorf("npm: license %q, location %q", p.License, p.Location)
	}
}

func TestLockFileWinsOverNodeModules(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"app/package-lock.json":                 devLock,
		"app/node_modules/a/package.json":       manifest("a", "1.0.0"),
		"app/node_modules/tool/package.json":    manifest("tool", "2.0.0"),
		"app/node_modules/@z/late/package.json": manifest("@z/late", "1.0.0"),
	})
	expectNPM(t, root, "a@1.0.0", "tool@2.0.0 (dev)")
}

// Whoever can write next to a node_modules must not hide it with a lock file that says nothing.
func TestUselessLockFileDoesNotHideNodeModules(t *testing.T) {
	for name, content := range map[string]string{
		"package-lock.json": `{"lockfileVersion":3,"packages":{}}`,
		"yarn.lock":         "",
		"pnpm-lock.yaml":    "lockfileVersion: '9.0'\n",
	} {
		for _, content := range []string{content, "{{{ not a lock file"} {
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"app/" + name:                     content,
				"app/node_modules/a/package.json": manifest("a", "1.0.0"),
			})
			expectNPM(t, root, "a@1.0.0")
		}
	}
}

func TestLockFileHigherUpTakesOnlyWhatItLists(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"package-lock.json":                                 devLock,
		"packages/web/node_modules/tool/package.json":       manifest("tool", "2.0.0"),
		"packages/web/node_modules/tool-other/package.json": manifest("tool", "3.0.0"),
		"usr/lib/node_modules/npm/package.json":             manifest("npm", "10.9.9"),
	})
	expectNPM(t, root, "a@1.0.0", "npm@10.9.9", "tool@2.0.0 (dev)", "tool@3.0.0")
}

func TestMalformedPackageJSONIsLeftOut(t *testing.T) {
	root := t.TempDir()
	bad := map[string]string{
		"empty": "", "array": "[]", "types": `{"name":1,"version":2}`, "noversion": `{"name":"noversion"}`,
		"path": manifest("../../etc/passwd", "1.0.0"), "purl": manifest("a?x=1#y", "1.0.0"),
		"newline": manifest("a\nb", "1.0.0"), "scope": manifest("@a/b/c", "1.0.0"),
		"range": manifest("range", "^1.0.0"), "shell": manifest("shell", "1.0.0;id"),
		"long": manifest(strings.Repeat("a", 215), "1.0.0"), "longversion": manifest("longversion", "1.0.0-"+strings.Repeat("a", 300)),
	}
	files := map[string]string{"app/node_modules/good/package.json": manifest("good", "v1.2.3-beta.1+build")}
	for dir, content := range bad {
		files["app/node_modules/"+dir+"/package.json"] = content
	}
	writeTree(t, root, files)
	expectNPM(t, root, "good@1.2.3-beta.1+build")
}

func TestNodeModulesLinksAreNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating links needs a privilege on Windows")
	}
	outside, root := t.TempDir(), t.TempDir()
	writeTree(t, outside, map[string]string{"secret/package.json": manifest("outside", "1.0.0"), "node_modules/deep/package.json": manifest("deep", "1.0.0")})
	writeTree(t, root, map[string]string{"app/node_modules/a/package.json": manifest("a", "1.0.0")})
	nm := filepath.Join(root, "app", "node_modules")
	for link, target := range map[string]string{
		filepath.Join(nm, "linked"):            filepath.Join(outside, "secret"),
		filepath.Join(nm, "a", "node_modules"): nm, // a loop
		filepath.Join(root, "node_modules"):    filepath.Join(outside, "node_modules"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	expectNPM(t, root, "a@1.0.0")
}

// The npm a distribution's nodejs package brings is covered by that package's own advisories.
func TestInstalledNPMOfAnOSPackageIsOSManaged(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"usr/share/nodejs-x/node_modules/tar/package.json": manifest("tar", "6.2.1"),
		"usr/local/lib/node_modules/glob/package.json":     manifest("glob", "10.0.0"),
		"var/lib/dpkg/info/npm.list":                       "/usr/share/nodejs-x/node_modules/tar/package.json\n",
	})
	pkgs, err := (&NPMCollector{}).Collect(root, false, true)
	if err != nil {
		t.Fatal(err)
	}
	markOSManaged(pkgs, root, false)
	for _, p := range pkgs {
		if owned := p.Category == inventory.CategoryOSManaged; owned != (p.Name == "tar") {
			t.Errorf("%s: category %q", p.Name, p.Category)
		}
	}
	if len(pkgs) != 2 {
		t.Errorf("got %d packages, want 2", len(pkgs))
	}
}
