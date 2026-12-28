package collector

import (
	"os"
	"path/filepath"
	"testing"
)

// A directory given as --scan-path is read whatever it is called; one of the same
// name below it is still left out.
func TestScanPathWithAnExcludedName(t *testing.T) {
	files := map[string]string{
		"pom.xml":          `<project><groupId>a</groupId><artifactId>b</artifactId><version>1</version><dependencies><dependency><groupId>g</groupId><artifactId>dep</artifactId><version>1.0</version></dependency></dependencies></project>`,
		"gradle.lockfile":  "g:dep:1.0=runtimeClasspath\n",
		"composer.lock":    `{"packages":[{"name":"g/dep","version":"1.0"}]}`,
		"Cargo.lock":       "version = 3\n[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		"go.mod":           "module a\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n",
		"Gemfile.lock":     "GEM\n  remote: https://rubygems.org/\n  specs:\n    dep (1.0)\n\nDEPENDENCIES\n  dep\n",
		"requirements.txt": "dep==1.0\n",
		"package-lock.json": `{"name":"a","lockfileVersion":3,"packages":{"":{"dependencies":{"dep":"1.0.0"}},` +
			`"node_modules/dep":{"version":"1.0.0","resolved":"https://registry.npmjs.org/dep/-/dep-1.0.0.tgz"}}}`,
		"packages.lock.json": `{"version":1,"dependencies":{"net8.0":{"dep":{"type":"Direct","resolved":"1.0.0"}}}}`,
	}
	cases := []struct {
		c    Collector
		file string
		dirs []string
	}{
		{&MavenCollector{}, "pom.xml", []string{"target", ".m2", ".git"}},
		{&GradleCollector{}, "gradle.lockfile", []string{"build", ".gradle"}},
		{&ComposerCollector{}, "composer.lock", []string{"vendor"}},
		{&CargoCollector{}, "Cargo.lock", []string{"target"}},
		{&GoCollector{}, "go.mod", []string{"vendor", "testdata"}},
		{&BundlerCollector{}, "Gemfile.lock", []string{".bundle"}},
		{&PyPICollector{}, "requirements.txt", []string{".tox", ".git"}},
		{&NPMCollector{}, "package-lock.json", []string{"node_modules"}},
		{&NuGetCollector{}, "packages.lock.json", []string{"node_modules"}},
	}
	for _, tc := range cases {
		for _, name := range tc.dirs {
			base := t.TempDir()
			root := filepath.Join(base, name)
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, tc.file), []byte(files[tc.file]), 0o644); err != nil {
				t.Fatal(err)
			}
			if pkgs, err := tc.c.Collect(root, false, false); err != nil || len(pkgs) == 0 {
				t.Errorf("%s: scan path %s gave %d packages, %v; want its %s read", tc.c.Name(), name, len(pkgs), err, tc.file)
			}
			if pkgs, err := tc.c.Collect(base, false, false); err != nil || len(pkgs) != 0 {
				t.Errorf("%s: %s below the scan path gave %d packages, %v; want it left out", tc.c.Name(), name, len(pkgs), err)
			}
		}
	}
}
