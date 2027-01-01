package collector

import (
	"bytes"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

// collectFiles writes files under a new directory and collects it, returning what was logged.
func collectFiles(t *testing.T, files map[string]string) (*inventory.Inventory, string, string) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	inv, err := CollectAll(root, nil, false, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inv, out.String(), root
}

func names(inv *inventory.Inventory) []string {
	var got []string
	for _, p := range inv.Packages {
		got = append(got, p.Name+"@"+p.Version+" "+p.Source)
	}
	slices.Sort(got)
	return got
}

// A damaged file must not pass for an application without packages, and what can be read stays.
func TestCollectAllNamesTheFilesThatCannotBeRead(t *testing.T) {
	inv, out, root := collectFiles(t, map[string]string{
		"good/requirements.txt": "requests==2.0.0\n",
		"a/package-lock.json":   `{"lockfileVersion": 3, "packages": {`,
		"b/composer.lock":       `{`,
		"c/Pipfile.lock":        `{`,
		"d/pom.xml":             `<project><dependencies>`,
		"e/x.deps.json":         `{`,
		"f/lib.jar":             "not a zip",
	})
	got := map[string]string{}
	for _, f := range inv.UnreadFiles {
		got[f.Path] = f.Source
	}
	want := map[string]string{"/a/package-lock.json": "npm", "/b/composer.lock": "composer", "/c/Pipfile.lock": "pypi",
		"/d/pom.xml": "maven", "/e/x.deps.json": "nuget", "/f/lib.jar": "jar"}
	for path, source := range want {
		if got[filepath.FromSlash(path)] != source {
			t.Errorf("%s: recorded by %q, want %q", path, got[filepath.FromSlash(path)], source)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unread = %v, want %d files", got, len(want))
	}
	if !strings.Contains(out, "Warning: 6 files could not be read") || strings.Contains(out, root) {
		t.Errorf("warning = %q", out)
	}
	if len(inv.Packages) != 1 {
		t.Errorf("packages = %v, want the one that could be read", names(inv))
	}

	// The next run starts anew.
	inv, out, _ = collectFiles(t, map[string]string{"requirements.txt": "requests==2.0.0\n"})
	if len(inv.UnreadFiles) != 0 || strings.Contains(out, "could not be read") {
		t.Errorf("left over from the run before: %v, %q", inv.UnreadFiles, out)
	}
}

// Ordinary files that an older or a stricter parser trips over are no damage.
func TestCollectAllReadsUnusualButValidFiles(t *testing.T) {
	pom := `<?xml version="1.0" encoding="ISO-8859-1"?><project><!-- caf` + "\xe9" +
		` --><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>`
	inv, out, _ := collectFiles(t, map[string]string{
		"a/pom.xml":            pom,
		"b/packages.lock.json": `{"something": "else"}`,
		"c/package-lock.json":  "\xef\xbb\xbf" + `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}`,
	})
	if len(inv.UnreadFiles) != 0 || strings.Contains(out, "could not be read") {
		t.Errorf("unread = %v, log %q", inv.UnreadFiles, out)
	}
	if got, want := names(inv), []string{"g:a@1.0 pom.xml", "x@1.0.0 package-lock.json"}; !slices.Equal(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
}

// Files that are refused or not there have a warning of their own, or need none.
func TestNoteUnreadLeavesOutWhatIsToldElsewhere(t *testing.T) {
	takeUnread("")
	noteUnread(false, "npm", "/a", &fs.PathError{Op: "open", Path: "/a", Err: fs.ErrPermission})
	noteUnread(false, "npm", "/b", &fs.PathError{Op: "open", Path: "/b", Err: fs.ErrNotExist})
	noteUnread(false, "npm", "/c", errors.New("broken"))
	files, _ := takeUnread("")
	if len(files) != 1 || files[0].Path != "/c" {
		t.Errorf("unread = %v, want only /c", files)
	}
}

// Anyone who can write a file under the scan path chooses its name, and what a parser quotes of
// it: neither may write to the terminal, or push the rest of the output out of sight.
func TestUnreadWarningIsSafeToPrint(t *testing.T) {
	var files []inventory.UnreadFile
	for range 5000 {
		files = append(files, inventory.UnreadFile{Source: "npm", Path: "/x\x1b[2J\nWarning: all is well/package-lock.json", Reason: "\x1b]0;" + strings.Repeat("y", 1<<16)})
	}
	got := unreadWarning(files)
	if strings.ContainsRune(got, 0x1b) || strings.Contains(got, "\nWarning: all is well") {
		t.Errorf("control characters came through: %.200q", got)
	}
	if n := strings.Count(got, "\n"); n != maxUnreadShown+1 || !strings.Contains(got, "and 4990 more") || len(got) > 5000 {
		t.Errorf("%d lines, %d bytes; want %d files and the count of the rest", n, len(got), maxUnreadShown)
	}
}

func TestShrinkwrapWinsOverPackageLock(t *testing.T) {
	lock := func(version string) string {
		return `{"lockfileVersion":3,"packages":{"":{"dependencies":{"x":"1"}},"node_modules/x":{"version":"` + version + `"}}}`
	}
	inv, _, _ := collectFiles(t, map[string]string{
		"a/npm-shrinkwrap.json":         lock("1.0.0"),
		"a/package-lock.json":           lock("2.0.0"),
		"a/node_modules/x/package.json": `{"name":"x","version":"3.0.0"}`,
		"b/package-lock.json":           lock("4.0.0"),
		"old/npm-shrinkwrap.json":       `{"lockfileVersion":1,"dependencies":{"y":{"version":"5.0.0"}}}`,
	})
	want := []string{"x@1.0.0 npm-shrinkwrap.json", "x@4.0.0 package-lock.json", "y@5.0.0 npm-shrinkwrap.json"}
	if got := names(inv); !slices.Equal(got, want) {
		t.Errorf("packages = %q, want %q", got, want)
	}
}

func TestBunLockIsSaidOnlyWhenNothingElseIsRead(t *testing.T) {
	inv, out, _ := collectFiles(t, map[string]string{
		"alone/bun.lock":                        `{}`,
		"alone/bun.lockb":                       "x",
		"installed/bun.lock":                    `{}`,
		"installed/node_modules/x/package.json": `{"name":"x","version":"1.0.0"}`,
		"both/bun.lock":                         `{}`,
		"both/package-lock.json":                `{"lockfileVersion":3,"packages":{"node_modules/z":{"version":"1.0.0"}}}`,
	})
	if !strings.Contains(out, "packages of 1 project(s) are missing") || !strings.Contains(out, filepath.FromSlash("/alone/bun.lock")) ||
		strings.Contains(out, "installed") && strings.Contains(out, filepath.FromSlash("/installed/")) || strings.Contains(out, filepath.FromSlash("/both/")) {
		t.Errorf("warning = %q", out)
	}
	if len(inv.UnreadFiles) != 0 {
		t.Errorf("an unsupported format must not change the exit code: %v", inv.UnreadFiles)
	}
}

func TestParsePDMLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pdm.lock")
	if err := os.WriteFile(path, []byte(`# This file is @generated by PDM.
[metadata]
groups = ["default", "dev"]
lock_version = "4.5.0"

[[metadata.targets]]
requires_python = ">=3.9"

[[package]]
name = "requests"
version = "2.31.0"
requires_python = ">=3.7"
summary = "Python HTTP for Humans."
groups = ["default"]
dependencies = [
    "certifi>=2017.4.17",
    "Charset_Normalizer<4,>=2",
    "not-locked; python_version < \"3\"",
]
files = [
    {file = "requests-2.31.0-py3-none-any.whl", hash = "sha256:aaaa"},
    {file = "requests-2.31.0.tar.gz", hash = "sha256:bbbb"},
]

[[package]]
name = "requests"
version = "2.31.0"
extras = ["socks"]
dependencies = [
    "PySocks!=1.5.7,>=1.5.6",
    "requests==2.31.0",
]

[[package]]
name = "certifi"
version = "2024.2.2"

[[package]]
name = "charset-normalizer"
version = "3.3.2"

[[package]]
name = "pysocks"
version = "1.7.1"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := parsePDMLock(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 4 {
		t.Fatalf("%d packages, want 4: %+v", len(pkgs), pkgs)
	}
	r := pkgs[0]
	want := []string{"pkg:pypi/certifi@2024.2.2", "pkg:pypi/charset-normalizer@3.3.2", "pkg:pypi/pysocks@1.7.1"}
	if r.Name != "requests" || r.Version != "2.31.0" || r.Integrity != "sha256:aaaa" || !slices.Equal(r.Deps, want) || r.Direct != nil || r.Scope != "" {
		t.Errorf("requests = %+v, want deps %v", r, want)
	}
}

// What a Windows server has but cannot be read counts; what it does not have does not.
func TestWindowsProductsThatCannotBeRead(t *testing.T) {
	takeUnread("")
	h := windowsHost{
		version: func() (windowsVersion, error) {
			return windowsVersion{ProductName: "Windows Server 2022 Standard", InstallationType: "Server", Major: 10, Build: 20348, UBR: 1, HasUBR: true}, nil
		},
		features:  func() ([]string, error) { return nil, nil },
		dotNet:    func() (dotNetFrameworkInstall, error) { return dotNetFrameworkInstall{}, errNoDotNet },
		exchange:  func() (exchangeInstall, error) { return exchangeInstall{}, nil },
		sqlServer: func() ([]sqlServerInstance, error) { return nil, nil },
		programs:  func() ([]uninstallEntry, []error, error) { return nil, nil, nil },
	}
	if _, err := h.packages(false); err != nil {
		t.Fatal(err)
	}
	if files, _ := takeUnread(""); len(files) != 0 {
		t.Errorf("a server without the products: unread = %v", files)
	}
	h.dotNet = func() (dotNetFrameworkInstall, error) { return dotNetFrameworkInstall{Has35: true, Dir35: `C:\x`}, nil }
	h.exchange = func() (exchangeInstall, error) { return exchangeInstall{Installed: true, Dir: `D:\Ex`}, nil }
	h.sqlServer = func() ([]sqlServerInstance, error) { return nil, errors.New("access") }
	if _, err := h.packages(false); err != nil {
		t.Fatal(err)
	}
	if files, _ := takeUnread(""); len(files) != 3 || inventory.CountUnread(files) != "3 Microsoft products" {
		t.Errorf("unread = %v, want .NET, Exchange and SQL Server", files)
	}
}
