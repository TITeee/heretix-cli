package collector

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

// parseLock runs parse on content and returns the packages by "name@version".
func parseLock(t *testing.T, parse func(string, bool) ([]inventory.Package, error), content string) map[string]inventory.Package {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lockfile")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := parse(path, false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := make(map[string]inventory.Package)
	for _, p := range pkgs {
		got[p.Name+"@"+p.Version] = p
	}
	return got
}

func wantPackages(t *testing.T, got map[string]inventory.Package, want ...string) {
	t.Helper()
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("%s is missing", w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d packages, want %d: %v", len(got), len(want), got)
	}
}

func TestParsePackageLock_AliasIsReportedAsTheRealPackage(t *testing.T) {
	got := parseLock(t, parsePackageLock, `{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"cjs": "npm:string-width@^4.2.0"}},
    "node_modules/cjs": {"name": "string-width", "version": "4.2.3", "requires": {"strip-cjs": "npm:strip-ansi@^6.0.1"}},
    "node_modules/strip-cjs": {"name": "strip-ansi", "version": "6.0.1"},
    "node_modules/@scope/plain": {"version": "1.0.0", "dev": true}
  }
}`)
	wantPackages(t, got, "string-width@4.2.3", "strip-ansi@6.0.1", "@scope/plain@1.0.0")
	p := got["string-width@4.2.3"]
	if p.Direct == nil || !*p.Direct {
		t.Errorf("the aliased direct dependency is not direct: %+v", p)
	}
	if len(p.Deps) != 1 || p.Deps[0] != "pkg:npm/strip-ansi@6.0.1" {
		t.Errorf("Deps = %v", p.Deps)
	}
}

func TestParsePackageLock_V1Alias(t *testing.T) {
	got := parseLock(t, parsePackageLock, `{
  "lockfileVersion": 1,
  "dependencies": {
    "cjs": {"version": "npm:string-width@4.2.3", "dependencies": {"s": {"version": "npm:@scope/real@1.0.0"}}},
    "plain": {"version": "2.0.0"}
  }
}`)
	wantPackages(t, got, "string-width@4.2.3", "@scope/real@1.0.0", "plain@2.0.0")
}

func TestParsePnpmLock_V5(t *testing.T) {
	got := parseLock(t, parsePnpmLock, `lockfileVersion: 5.4

importers:

  .:
    specifiers:
      lodash: ^4.17.15
    devDependencies:
      lodash: 4.17.21
      '@babel/core': 7.16.0_supports-color@8.1.1

packages:

  /lodash/4.17.21:
    resolution: {integrity: sha512-aaaa==}
    dev: true

  /@babel/core/7.16.0_supports-color@8.1.1:
    resolution: {integrity: sha512-bbbb==}
    dependencies:
      name: 9.9.9
      version: 9.9.9

  registry.example.com/private/1.2.3:
    resolution: {integrity: sha512-cccc==, registry: https://registry.example.com/, tarball: https://registry.example.com/private-1.2.3.tgz}
    name: private
    version: 1.2.3

  github.com/someone/forked/0123456789abcdef0123456789abcdef01234567:
    resolution: {tarball: https://codeload.github.com/someone/forked/tar.gz/0123}
    name: forked
    version: 1.2.0
    dev: true

  file:local.tgz:
    resolution: {integrity: sha512-dddd==, tarball: file:local.tgz}
    name: local
    version: 3.0.0
`)
	wantPackages(t, got, "lodash@4.17.21", "@babel/core@7.16.0", "private@1.2.3", "forked@1.2.0", "local@3.0.0")
	for name, direct := range map[string]bool{"lodash@4.17.21": true, "@babel/core@7.16.0": true, "forked@1.2.0": false} {
		if d := got[name].Direct; d == nil || *d != direct {
			t.Errorf("%s: Direct = %v, want %v", name, d, direct)
		}
	}
	if got["lodash@4.17.21"].Integrity != "sha512-aaaa==" {
		t.Errorf("integrity = %q", got["lodash@4.17.21"].Integrity)
	}
}

// Without "importers:", which dependencies are direct is not known.
func TestParsePnpmLock_V5SingleProject(t *testing.T) {
	got := parseLock(t, parsePnpmLock, "lockfileVersion: 5.3\n\ndependencies:\n  lodash: 4.17.21\n\npackages:\n\n  /lodash/4.17.21:\n    dev: false\n")
	wantPackages(t, got, "lodash@4.17.21")
	if d := got["lodash@4.17.21"].Direct; d != nil {
		t.Errorf("Direct = %v, want unknown", *d)
	}
}

func TestParsePnpmLock_AliasOfAProductionDependencyIsNotExcluded(t *testing.T) {
	got := parseLock(t, parsePnpmLock, `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '@isaacs/cliui':
        specifier: ^8.0.0
        version: 8.0.2
      cjs:
        specifier: npm:wrap-ansi@^7.0.0
        version: wrap-ansi@7.0.0

packages:

  '@isaacs/cliui@8.0.2':
    resolution: {integrity: sha512-aaaa==}

  '@sxzz/popperjs-es@2.11.7':
    resolution: {integrity: sha512-eeee==}

  string-width@4.2.3:
    resolution: {integrity: sha512-bbbb==}

  wrap-ansi@7.0.0:
    resolution: {integrity: sha512-cccc==}

  devtool@1.0.0:
    resolution: {integrity: sha512-dddd==}

snapshots:

  '@isaacs/cliui@8.0.2':
    dependencies:
      string-width-cjs: string-width@4.2.3
      popper: '@sxzz/popperjs-es@2.11.7'
      local: '@app/local@file:packages/local'
      forked: https://codeload.github.com/someone/forked/tar.gz/0123

  '@sxzz/popperjs-es@2.11.7': {}

  '@app/local@file:packages/local': {}

  forked@https://codeload.github.com/someone/forked/tar.gz/0123: {}

  string-width@4.2.3: {}

  wrap-ansi@7.0.0: {}

  devtool@1.0.0: {}
`)
	wantPackages(t, got, "@isaacs/cliui@8.0.2", "string-width@4.2.3", "wrap-ansi@7.0.0", "devtool@1.0.0", "@sxzz/popperjs-es@2.11.7")
	for name, scope := range map[string]string{"@isaacs/cliui@8.0.2": "", "string-width@4.2.3": "", "wrap-ansi@7.0.0": "", "@sxzz/popperjs-es@2.11.7": "", "devtool@1.0.0": "excluded"} {
		if got[name].Scope != scope {
			t.Errorf("%s: Scope = %q, want %q", name, got[name].Scope, scope)
		}
	}
	if d := got["wrap-ansi@7.0.0"].Direct; d == nil || !*d {
		t.Error("the aliased direct dependency is not direct")
	}
}

// A lockfile comes from the scanned directory, so it can hold anything.
func TestParsePnpmLock_V5HostileKeys(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	keys := []string{"/", "//", "/@", "/@/", "/@//", "/a", "/a/", "/a/_", "/a/latest", "/@a/b", "/../../etc/1.0.0/x", "''", ""}
	content := "lockfileVersion: 5.4\n\npackages:\n\n"
	for _, k := range keys {
		content += "  " + k + ":\n    dev: false\n"
	}
	wantPackages(t, parseLock(t, parsePnpmLock, content+"  /ok/1.0.0:\n    dev: false\n"), "ok@1.0.0")
	if !strings.Contains(buf.String(), "Warning: 13 of 14 entries") {
		t.Errorf("no warning about the unread entries: %q", buf.String())
	}
}

func wantScopes(t *testing.T, got map[string]inventory.Package, want map[string]string) {
	t.Helper()
	for name, scope := range want {
		if p, ok := got[name]; !ok || p.Scope != scope {
			t.Errorf("%s: found %v, Scope = %q, want %q", name, ok, p.Scope, scope)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d packages, want %d", len(got), len(want))
	}
}

// What a production install contains is checked for vulnerabilities, a dev-only package is
// not, so each kind of production dependency must be told from the dev-only ones.
func TestParsePnpmLock_ProductionDependenciesOfAWorkspace(t *testing.T) {
	got := parseLock(t, parsePnpmLock, `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      root:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      devtool:
        specifier: ^1.0.0
        version: 1.0.0
    optionalDependencies:
      optional:
        specifier: ^1.0.0
        version: 1.0.0

  packages/app:
    dependencies:
      app:
        specifier: ^1.0.0
        version: 1.0.0(peer@1.0.0)
      ui:
        specifier: workspace:*
        version: link:../ui
    devDependencies:
      apptool:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  root@1.0.0:
    resolution: {integrity: x}
  devtool@1.0.0:
    resolution: {integrity: x}
  optional@1.0.0:
    resolution: {integrity: x}
  app@1.0.0:
    resolution: {integrity: x}
  apptool@1.0.0:
    resolution: {integrity: x}
  native@1.0.0:
    resolution: {integrity: x}
  shared@1.0.0:
    resolution: {integrity: x}

snapshots:

  app@1.0.0(peer@1.0.0):
    dependencies:
      shared: 1.0.0
    optionalDependencies:
      native: 1.0.0

  apptool@1.0.0:
    dependencies:
      shared: 1.0.0

  devtool@1.0.0: {}

  native@1.0.0:
    optional: true

  optional@1.0.0:
    optional: true

  root@1.0.0: {}

  shared@1.0.0: {}
`)
	wantScopes(t, got, map[string]string{
		"root@1.0.0":     "",
		"optional@1.0.0": "", "app@1.0.0": "", "native@1.0.0": "", "shared@1.0.0": "",
		"devtool@1.0.0": "excluded", "apptool@1.0.0": "excluded",
	})
}

func TestParsePnpmLock_BeforeV9UsesItsDevFlag(t *testing.T) {
	importers := "\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n"
	for name, content := range map[string]string{
		"6.0": "lockfileVersion: '6.0'\n" + importers + `
packages:

  /a@1.0.0:
    resolution: {integrity: x}
    dependencies:
      b: 1.0.0
    dev: false

  /b@1.0.0:
    resolution: {integrity: x}

  /c@1.0.0:
    resolution: {integrity: x}
    dev: true
`,
		"5.4": `lockfileVersion: 5.4

packages:

  /a/1.0.0:
    dev: false

  /b/1.0.0:
    resolution: {integrity: x}

  /c/1.0.0:
    dev: true
`,
	} {
		t.Run(name, func(t *testing.T) {
			wantScopes(t, parseLock(t, parsePnpmLock, content), map[string]string{"a@1.0.0": "", "b@1.0.0": "", "c@1.0.0": "excluded"})
		})
	}
}

// A graph with a hole cannot show that a package is dev-only.
func TestParsePnpmLock_IncompleteGraphExcludesNothing(t *testing.T) {
	got := parseLock(t, parsePnpmLock, `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  a@1.0.0:
    resolution: {integrity: x}

  b@1.0.0:
    resolution: {integrity: x}

snapshots:

  a@1.0.0:
    dependencies:
      gone: 1.0.0

  b@1.0.0: {}
`)
	wantScopes(t, got, map[string]string{"a@1.0.0": "", "b@1.0.0": ""})
}

func TestParsePnpmLock_V6PackagesFromElsewhere(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	got := parseLock(t, parsePnpmLock, `lockfileVersion: '6.0'

packages:

  /plain@1.0.0(peer@2.0.0):
    resolution: {integrity: x}

  github.com/someone/forked/0123456789abcdef0123456789abcdef01234567:
    resolution: {tarball: https://codeload.github.com/someone/forked/tar.gz/0123}
    name: forked
    version: 1.2.0

  file:packages/@app/local:
    resolution: {directory: packages/@app/local, type: directory}
    name: '@app/local'
`)
	wantPackages(t, got, "plain@1.0.0", "forked@1.2.0")
	if buf.Len() != 0 {
		t.Errorf("warned about a directory of the project: %q", buf.String())
	}
}
