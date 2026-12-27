//go:build unix

package collector

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/detector"
)

// Anyone who can write somewhere in a scanned filesystem can leave a named pipe there
// under a name the scan reads. It must not stop the scan, nor hide what is next to it.
func TestScanGoesOnPastNamedPipes(t *testing.T) {
	root := t.TempDir()
	mkpipe := func(dir, name string) {
		path := filepath.Join(root, dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		"etc/os-release", "usr/lib/os-release", "etc/alpine-release", "var/lib/dpkg/status", "lib/apk/db/installed",
		"var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages",
		"var/lib/dpkg/status.d/a", "var/lib/dpkg/info/a.list", "var/lib/apt/lists/x_dists_y_main_binary-amd64_Packages",
	} {
		mkpipe("", name)
	}
	for _, name := range []string{
		"package.json", ".npmrc", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
		"node_modules/a/package.json", "node_modules/.package-lock.json", "node_modules/.pnpm/a@1.0.0/node_modules/a/package.json",
		"requirements.txt", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock", "pyproject.toml", "setup.py", "pip.conf",
		"lib/python3/site-packages/a-1.dist-info/METADATA", "go.mod", "go.sum", "go.env", "app",
		"composer.json", "composer.lock", "vendor/composer/installed.json", "Cargo.toml", "Cargo.lock",
		"Gemfile", "Gemfile.lock", ".bundle/config", "packages.lock.json", "packages.config", "a.deps.json", "a.csproj",
		"wp-includes/version.php", "wp-content/plugins/a/a.php", "wp-content/themes/a/style.css",
		"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "gradle/libs.versions.toml", "a.jar", "a.war",
		"include/node/node_version.h", "include/python3/patchlevel.h", "release",
		".github/workflows/ci.yml", ".gitlab-ci.yml", "Jenkinsfile", "Makefile", "a.js", "a.ts", "a.py", "a.sh", ".env",
	} {
		mkpipe("pipes", name)
	}
	ok := filepath.Join(root, "ok")
	if err := os.MkdirAll(ok, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ok, "requirements.txt"), []byte("found==1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	for _, isContainer := range []bool{false, true} {
		done := make(chan bool, 1)
		go func() {
			inv, err := CollectAll(root, nil, false, isContainer, nil)
			found := false
			if err == nil {
				for _, p := range inv.Packages {
					found = found || p.Name == "found"
				}
			}
			_, _ = detector.RunAll(root, false, isContainer, false)
			done <- found
		}()
		select {
		case found := <-done:
			if !found {
				t.Error("the package next to the pipes was not collected")
			}
		case <-time.After(60 * time.Second):
			t.Fatal("the scan waits for a named pipe")
		}
	}
	if !strings.Contains(logged.String(), "not read") {
		t.Errorf("nothing was said about the files left out: %q", logged.String())
	}
}

// A file found by walking is opened through safefile. /proc (runtime.go) is the
// kernel's own.
func TestScannedFilesAreOpenedSafely(t *testing.T) {
	direct := regexp.MustCompile(`(?m)^[^/\n]*(\bos\.(Open|OpenFile|ReadFile)\(|buildinfo\.ReadFile\(|zip\.OpenReader\()`)
	for _, dir := range []string{".", "../detector"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources in %s: %v", dir, err)
		}
		for _, file := range files {
			if name := filepath.Base(file); strings.HasSuffix(name, "_test.go") || name == "runtime.go" {
				continue
			}
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range direct.FindAllString(string(src), -1) {
				if strings.Contains(m, "os.O_") || strings.Contains(m, "out, err :=") {
					continue // written, not read
				}
				t.Errorf("%s: %q: use safefile", file, strings.TrimSpace(m))
			}
		}
	}
}
