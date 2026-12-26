package collector

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// fakeBuildTools puts programs named like the build tools in PATH that only record that
// they ran, and returns a function that says which did.
func fakeBuildTools(t *testing.T) func() []string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tools are shell scripts")
	}
	bin, ran := t.TempDir(), t.TempDir()
	for _, tool := range []string{"go", "mvn", "gradle", "ruby", "npm", "pnpm", "pip", "pip3"} {
		script := "#!/bin/sh\n: > '" + filepath.Join(ran, tool) + "'\nexit 1\n"
		if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	return func() (names []string) {
		entries, err := os.ReadDir(ran)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
}

func projects(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"go/go.mod":               "module example.com/x\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/net v0.1.0\n\tgolang.org/x/text v0.3.0 // indirect\n)\n",
		"maven/pom.xml":           "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1</version></dependency></dependencies></project>",
		"gradle/build.gradle":     "dependencies { implementation 'g:b:2' }\n",
		"ruby/Gemfile":            "gem 'rake'\n",
		"ruby/Gemfile.lock":       "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.6)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake\n",
		"ruby/.bundle/config":     "---\nBUNDLE_WITHOUT: \"test\"\n",
		"npm/package-lock.json":   `{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0"}}}`,
		"python/requirements.txt": "requests==2.0.0\n",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// What is scanned must not decide what runs: without --build-tools no program is
// started for a project, and an image never starts one.
func TestCollectAll_RunsNothingForAProject(t *testing.T) {
	dir := projects(t)
	for name, tt := range map[string]struct{ buildTools, image bool }{
		"a directory": {false, false}, "an image": {false, true}, "an image with the flag": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			ran := fakeBuildTools(t)
			BuildTools = tt.buildTools
			defer func() { BuildTools = false }()
			inv, err := CollectAll(dir, nil, false, tt.image, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := ran(); len(got) != 0 {
				t.Errorf("ran %v", got)
			}
			var names []string
			for _, p := range inv.Packages {
				names = append(names, p.Name)
			}
			for _, want := range []string{"golang.org/x/net", "golang.org/x/text", "g:a", "g:b", "rake", "left-pad", "requests"} {
				if !slices.Contains(names, want) {
					t.Errorf("%s is missing from %s", want, strings.Join(names, ", "))
				}
			}
		})
	}
}

func TestCollectAll_BuildToolsWhenAsked(t *testing.T) {
	ran := fakeBuildTools(t)
	BuildTools = true
	defer func() { BuildTools = false }()
	if _, err := CollectAll(projects(t), nil, false, false, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := ran(), []string{"go", "mvn", "ruby"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

func TestGoModCache(t *testing.T) {
	ran := fakeBuildTools(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("GOPATH", "")
	t.Setenv("GOMODCACHE", "")
	if got, want := goModCache(), filepath.Join(home, "go", "pkg", "mod"); got != want {
		t.Errorf("default = %s, want %s", got, want)
	}
	conf, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(conf, "go"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "go", "env"), []byte("GOPATH=/saved\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := goModCache(); got != filepath.FromSlash("/saved/pkg/mod") {
		t.Errorf("saved GOPATH gives %s", got)
	}
	t.Setenv("GOMODCACHE", "/cache")
	if got := goModCache(); got != "/cache" {
		t.Errorf("GOMODCACHE gives %s", got)
	}
	if got := ran(); len(got) != 0 {
		t.Errorf("ran %v", got)
	}
}
