package collector

import (
	"bytes"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const pnpmLockFixture = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      foo:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      devtool:
        specifier: ^2.0.0
        version: 2.0.0

packages:

  foo@1.0.0:
    resolution: {integrity: sha512-aaaa==}

  shared@1.0.0:
    resolution: {integrity: sha512-bbbb==}

  devtool@2.0.0:
    resolution: {integrity: sha512-cccc==}

  shared-dev-only@1.0.0:
    resolution: {integrity: sha512-dddd==}

snapshots:

  foo@1.0.0:
    dependencies:
      shared: 1.0.0

  shared@1.0.0: {}

  devtool@2.0.0:
    dependencies:
      shared-dev-only: 1.0.0

  shared-dev-only@1.0.0: {}
`

// pnpmLockFixtureNoImporters is the same package/snapshot graph but with no
// "importers:" section, simulating an older (pre-v7) pnpm-lock.yaml. Scope must
// not be computed in this case — there is no way to tell prod from dev roots.
const pnpmLockFixtureNoImporters = `lockfileVersion: '5.4'

packages:

  foo@1.0.0:
    resolution: {integrity: sha512-aaaa==}

  devtool@2.0.0:
    resolution: {integrity: sha512-cccc==}

snapshots:

  foo@1.0.0: {}

  devtool@2.0.0: {}
`

func writeLockfile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "pnpm-lock.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCollect_ContainerScanSkipsHostGlobalFallback guards against reporting this
// process's own host npm/pnpm global packages as belonging to a scanned
// container image. When no lockfile is found under scanPath and isContainer is
// true, Collect must return no packages rather than falling back to "npm list
// -g"/"pnpm list -g", which run against the host, not the extracted rootfs.
func TestNPMCollect_ContainerScanSkipsHostGlobalFallback(t *testing.T) {
	dir := t.TempDir() // no lockfiles, no node_modules — global fallback would otherwise trigger

	pkgs, err := (&NPMCollector{}).Collect(dir, false, true)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("Collect with isContainer=true returned %d packages, want 0 (host global fallback must not run for a container scan): %+v", len(pkgs), pkgs)
	}
}

// TestNPMCollect_NonRootScanSkipsHostGlobalFallback guards against reporting
// this host's own globally-installed npm/pnpm packages as belonging to a
// project scan that isn't scoped to the whole live filesystem (e.g. `collect
// --scan-path .`). See the 2026-08-30 investigation: scanning heretix-cli's
// own source tree — a Go project with no npm dependencies — picked up an
// unrelated globally-installed pnpm and its CVEs, because isContainer alone
// doesn't distinguish "scan this one directory" from "scan the whole host".
func TestNPMCollect_NonRootScanSkipsHostGlobalFallback(t *testing.T) {
	dir := t.TempDir() // absolute but not a filesystem root — global fallback would otherwise trigger

	pkgs, err := (&NPMCollector{}).Collect(dir, false, false)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("Collect on a non-root scanPath returned %d packages, want 0 (host global fallback must not run outside a whole-system scan): %+v", len(pkgs), pkgs)
	}
}

func TestParsePnpmLock_ScopeReflectsProdReachability(t *testing.T) {
	path := writeLockfile(t, pnpmLockFixture)
	pkgs, err := parsePnpmLock(path, false)
	if err != nil {
		t.Fatal(err)
	}

	scopes := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		scopes[p.Name] = p.Scope
	}

	want := map[string]string{
		"foo":             "",         // direct prod dependency
		"shared":          "",         // only reachable via foo (prod)
		"devtool":         "excluded", // direct dev dependency
		"shared-dev-only": "excluded", // only reachable via devtool (dev)
	}
	for name, wantScope := range want {
		if got, ok := scopes[name]; !ok {
			t.Errorf("package %q not found in parsed output", name)
		} else if got != wantScope {
			t.Errorf("package %q: got scope %q, want %q", name, got, wantScope)
		}
	}
}

func TestParsePnpmLock_NoImportersSectionLeavesScopeUnknown(t *testing.T) {
	path := writeLockfile(t, pnpmLockFixtureNoImporters)
	pkgs, err := parsePnpmLock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		if p.Scope != "" {
			t.Errorf("package %q: got scope %q, want \"\" (no importers section means prod/dev is unknowable)", p.Name, p.Scope)
		}
	}
}

func TestPurlToSnapshotKey(t *testing.T) {
	cases := map[string]string{
		"pkg:npm/foo@1.2.3":          "foo@1.2.3",
		"pkg:npm/%40scope/foo@1.2.3": "@scope/foo@1.2.3",
	}
	for purl, want := range cases {
		if got := purlToSnapshotKey(purl); got != want {
			t.Errorf("purlToSnapshotKey(%q) = %q, want %q", purl, got, want)
		}
	}
}

func TestParsePackageLock_ScopeReflectsDevField(t *testing.T) {
	content := `{
  "packages": {
    "": { "dependencies": { "foo": "1.0.0" }, "devDependencies": { "devtool": "2.0.0" } },
    "node_modules/foo": { "version": "1.0.0" },
    "node_modules/devtool": { "version": "2.0.0", "dev": true }
  }
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	pkgs, err := parsePackageLock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	scopes := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		scopes[p.Name] = p.Scope
	}
	if scopes["foo"] != "" {
		t.Errorf("foo: got scope %q, want \"\"", scopes["foo"])
	}
	if scopes["devtool"] != "excluded" {
		t.Errorf("devtool: got scope %q, want \"excluded\"", scopes["devtool"])
	}
}

func yarnPackages(t *testing.T, content string) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "yarn.lock")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := parseYarnLock(path, false)
	if err != nil {
		t.Fatalf("parseYarnLock: %v", err)
	}
	got := []string{}
	for _, p := range pkgs {
		if p.Ecosystem != "npm" || p.Source != "yarn.lock" || p.Location != path {
			t.Errorf("unexpected package fields: %+v", p)
		}
		got = append(got, p.Name+"@"+p.Version)
	}
	return got
}

func TestParseYarnLock_V1(t *testing.T) {
	got := yarnPackages(t, `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4", "@babel/code-frame@^7.12.13":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.13.tgz#dcfc"
  integrity sha512-HV1Cm0Q3ZrpCR93tkWOYiuYIgLxZXZFVG2VgK+MBWjUqZTundupbfx2aXarXuw5Ko5aMcjtJgbSs4vUGBS5v6g==
  dependencies:
    "@babel/highlight" "^7.12.13"
    version "^9.9.9"

ansi-styles@^3.2.0, ansi-styles@^3.2.1:
  version "3.2.1"

"semver@2 || 3 || 4 || 5", semver@^5.6.0:
  version "5.7.1"

lodash@^4.17.21:
  version "4.17.21"

"string-width-cjs@npm:string-width@^4.2.0", "string-width@^1.0.2 || 2 || 3 || 4":
  version "4.2.3"

"cjs@npm:@scope/real@^1.0.0":
  version "1.0.0"

"forked@git+ssh://git@github.com/someone/forked.git#v1":
  version "1.2.0"
`)
	want := []string{"@babel/code-frame@7.12.13", "ansi-styles@3.2.1", "semver@5.7.1", "lodash@4.17.21",
		"string-width@4.2.3", "@scope/real@1.0.0", "forked@1.2.0"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestParseYarnLock_Berry(t *testing.T) {
	content := `# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10

"@babel/core@npm:^7.0.0, @babel/core@npm:^7.8.3":
  version: 7.8.3
  resolution: "@babel/core@npm:7.8.3"
  dependencies:
    version: "npm:^9.9.9"
  checksum: 10/abc
  languageName: node
  linkType: hard

"string-width-cjs@npm:string-width@^4.2.0, string-width@npm:^4.1.0":
  version: 4.2.3
  resolution: "string-width@npm:4.2.3"

"typescript@npm:^5.0.0":
  version: 5.4.2
  resolution: "typescript@npm:5.4.2"

"typescript@patch:typescript@npm%3A^5.0.0#optional!builtin<compat/typescript>":
  version: 5.4.2
  resolution: "typescript@patch:typescript@npm%3A5.4.2#optional!builtin<compat/typescript>::version=5.4.2&hash=5adc0c"

"my-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-app@workspace:."
  linkType: soft

"utils@link:./utils::locator=my-app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "utils@link:./utils::locator=my-app%40workspace%3A."
`
	want := []string{"@babel/core@7.8.3", "string-width@4.2.3", "typescript@5.4.2"}
	for name, c := range map[string]string{"LF": content, "CRLF": strings.ReplaceAll(content, "\n", "\r\n")} {
		if got := yarnPackages(t, c); !slices.Equal(got, want) {
			t.Errorf("%s: got  %v\nwant %v", name, got, want)
		}
	}
}

func TestParseYarnLock_LongHeader(t *testing.T) {
	header := `"a@npm:^1.0.0` + strings.Repeat(", a@npm:^1.0.0", 10_000) + `":`
	got := yarnPackages(t, header+"\n  version: 1.0.0\n")
	if want := []string{"a@1.0.0"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseYarnLock_WarnsAboutUnreadEntries(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	if got := yarnPackages(t, "a@^1.0.0:\n  release 1.0.0\n\nb@^1.0.0:\n  version \"1.0.0\"\n"); !slices.Equal(got, []string{"b@1.0.0"}) {
		t.Errorf("got %v", got)
	}
	if !strings.Contains(buf.String(), "Warning: 1 of 2 entries") {
		t.Errorf("no warning about the unread entry: %q", buf.String())
	}

	buf.Reset()
	yarnPackages(t, "# yarn lockfile v1\n\n\n")
	yarnPackages(t, "\"app@workspace:.\":\n  version: 0.0.0-use.local\n")
	if buf.Len() != 0 {
		t.Errorf("warned about a lockfile without dependencies: %q", buf.String())
	}
}

// A lockfile comes from the scanned directory, so it can hold anything.
func TestParseYarnLock_HostileInput(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, c := range []string{
		"@:\n  version \"1\"\n", "@@:\n  version \"1\"\n", "\"@\":\n  version: 1\n", "\"\"@:\n  version \n",
		"a@npm:@:\n  version: 1\n  resolution: \n", "a@npm:@@@:\n  version: \"\n  resolution: \"\n",
		"\"a@1:\n  version \"1\"\n", "  version \"1\"\n", "a@1:\n  version \n", ":\n@:\n",
	} {
		yarnPackages(t, c)
	}
}
