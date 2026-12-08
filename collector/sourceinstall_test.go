package collector

import (
	"path/filepath"
	"sort"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

const nodeVersionH = `#ifndef SRC_NODE_VERSION_H_
#define SRC_NODE_VERSION_H_

#define NODE_MAJOR_VERSION 20
#define NODE_MINOR_VERSION 11
#define NODE_PATCH_VERSION 1

#define NODE_VERSION_IS_LTS 1
`

func collectRuntimes(t *testing.T, root string) map[string]inventory.Package {
	t.Helper()
	pkgs, err := (&RuntimesCollector{}).Collect(root, false, true)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]inventory.Package{}
	for _, p := range pkgs {
		if _, dup := byName[p.Name]; dup {
			t.Fatalf("%s reported twice", p.Name)
		}
		byName[p.Name] = p
	}
	return byName
}

func TestRuntimesCollectorReadsInstallsOutsideAPackageManager(t *testing.T) {
	root := t.TempDir()
	// The official node image: a release tarball unpacked into /usr/local.
	writeFile(t, filepath.Join(root, "usr/local/include/node/node_version.h"), nodeVersionH)
	writeFile(t, filepath.Join(root, "usr/local/bin/node"), "")
	// The official python image: built from source into /usr/local.
	writeFile(t, filepath.Join(root, "usr/local/include/python3.12/patchlevel.h"),
		"#define PY_MAJOR_VERSION 3\n#define PY_VERSION \"3.12.4+\"\n")
	writeFile(t, filepath.Join(root, "usr/local/bin/python3.12"), "")
	// The eclipse-temurin image.
	writeFile(t, filepath.Join(root, "opt/java/openjdk/release"),
		"IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_RUNTIME_VERSION=\"21.0.13+9-LTS\"\nJAVA_VERSION=\"21.0.13\"\n")
	writeFile(t, filepath.Join(root, "opt/java/openjdk/bin/java"), "")

	got := collectRuntimes(t, root)
	if len(got) != 3 {
		t.Fatalf("got %d runtimes, want 3: %v", len(got), got)
	}
	node := got["Node.js"]
	if node.Version != "20.11.1" || node.Ecosystem != ProductEcosystem || node.Source != nodejsInstallSource {
		t.Errorf("Node.js = %+v", node)
	}
	if node.Location != filepath.Join(root, "usr/local/include/node/node_version.h") {
		t.Errorf("Node.js location = %s, want the header, which an OS package would own", node.Location)
	}
	python := got["Python"]
	if python.Version != "3.12.4" || python.Ecosystem != ProductEcosystem || python.Source != pythonInstallSource {
		t.Errorf("Python = %+v", python)
	}
	java := got["Java"]
	if java.Version != "21.0.13" || java.Ecosystem != "" || java.Supplier != "Eclipse Adoptium" {
		t.Errorf("Java = %+v (no ecosystem: not checked)", java)
	}
}

func TestRuntimesCollectorNeedsTheExecutable(t *testing.T) {
	root := t.TempDir()
	// node-gyp's cache of the headers, and a -devel package's, with no runtime beside them.
	writeFile(t, filepath.Join(root, "root/.cache/node-gyp/20.11.1/include/node/node_version.h"), nodeVersionH)
	writeFile(t, filepath.Join(root, "usr/include/python3.9/patchlevel.h"), "#define PY_VERSION \"3.9.18\"\n")
	// A file named release that is not a Java install.
	writeFile(t, filepath.Join(root, "etc/release"), "JAVA_VERSION=\"1\"\n")
	// A Python with a header of another minor version than its executable.
	writeFile(t, filepath.Join(root, "opt/py/include/python3.11/patchlevel.h"), "#define PY_VERSION \"3.11.9\"\n")
	writeFile(t, filepath.Join(root, "opt/py/bin/python3.12"), "")

	if got := collectRuntimes(t, root); len(got) != 0 {
		t.Errorf("got %v, want nothing", got)
	}
}

func TestRuntimesCollectorReportsEachInstall(t *testing.T) {
	root := t.TempDir()
	// pyenv with two versions.
	for _, v := range []struct{ minor, version string }{{"3.11", "3.11.9"}, {"3.12", "3.12.4"}} {
		dir := filepath.Join(root, "home/u/.pyenv/versions", v.version)
		writeFile(t, filepath.Join(dir, "include/python"+v.minor+"/patchlevel.h"), "#define PY_VERSION \""+v.version+"\"\n")
		writeFile(t, filepath.Join(dir, "bin/python"+v.minor), "")
	}
	pkgs, err := (&RuntimesCollector{}).Collect(root, false, true)
	if err != nil {
		t.Fatal(err)
	}
	var versions []string
	for _, p := range pkgs {
		versions = append(versions, p.Version)
	}
	sort.Strings(versions)
	if len(versions) != 2 || versions[0] != "3.11.9" || versions[1] != "3.12.4" {
		t.Errorf("versions = %v", versions)
	}
}
