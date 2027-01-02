package container

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// extractBeside extracts entries into a rootfs that has a directory "outside" next to
// it, and fails the test when anything there changed.
func extractBeside(t *testing.T, headers []*tar.Header, data map[string]string) (rootfs string, left []string) {
	t.Helper()
	base := t.TempDir()
	needsSymlinks(t)
	rootfs = filepath.Join(base, "rootfs")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{rootfs, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "kept"), []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h := range headers {
		h.Mode = 0o644
		h.Linkname = strings.ReplaceAll(h.Linkname, "OUTSIDE", filepath.ToSlash(outside))
	}
	left, err := extract(bytes.NewReader(buildTar(t, headers, data)), rootfs, defaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	names, err := os.ReadDir(outside)
	if err != nil || len(names) != 1 {
		t.Errorf("outside the rootfs: %v (err %v)", names, err)
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "kept")); string(got) != "host" {
		t.Errorf("a file outside the rootfs was changed to %q", got)
	}
	return rootfs, left
}

func file(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg} }
func symlink(name, target string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
}
func hardLink(name, target string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target}
}

// Each of these tries to reach the directory next to the rootfs, for writing or for
// reading it later as if it were in the image.
func TestExtract_StaysInside(t *testing.T) {
	tests := map[string]struct {
		headers []*tar.Header
		reads   string // a path that must not give the host's file
	}{
		"a file through an absolute link":      {[]*tar.Header{symlink("link", "OUTSIDE"), file("link/kept")}, ""},
		"a file through a climbing link":       {[]*tar.Header{symlink("link", "../outside"), file("link/kept")}, ""},
		"a file over an absolute link":         {[]*tar.Header{symlink("kept", "OUTSIDE/kept"), file("kept")}, ""},
		"a directory through a link":           {[]*tar.Header{symlink("link", "../outside"), {Name: "link/new/", Typeflag: tar.TypeDir}}, ""},
		"a link through a link":                {[]*tar.Header{symlink("link", "../outside"), symlink("link/new", "x")}, ""},
		"a hard link through a link":           {[]*tar.Header{symlink("link", "../outside"), hardLink("stolen", "link/kept")}, "stolen"},
		"reading an absolute link":             {[]*tar.Header{symlink("stolen", "OUTSIDE/kept")}, "stolen"},
		"reading a climbing link":              {[]*tar.Header{symlink("a/b/stolen", "../../../outside/kept")}, "a/b/stolen"},
		"a hard link to a link, higher up":     {[]*tar.Header{symlink("a/b/l", "../../../outside/kept"), hardLink("stolen", "a/b/l")}, "stolen"},
		"a link placed higher than its name":   {[]*tar.Header{symlink("a/b/c", "/"), symlink("a/b/c/stolen", "../../../outside/kept")}, "stolen"},
		"a link valid until a hard link moves": {[]*tar.Header{{Name: "outside/", Typeflag: tar.TypeDir}, file("outside/kept"), symlink("a/l", "../outside/kept"), hardLink("stolen", "a/l")}, "stolen"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			data := map[string]string{}
			for _, h := range tt.headers {
				if h.Typeflag == tar.TypeReg {
					data[h.Name] = "image"
				}
			}
			rootfs, _ := extractBeside(t, tt.headers, data)
			if tt.reads != "" {
				if got, _ := os.ReadFile(filepath.Join(rootfs, tt.reads)); string(got) == "host" {
					t.Errorf("%s reads the host's file", tt.reads)
				}
			}
		})
	}
}

// Links that are ordinary in an image keep working, and mean the image's own files.
func TestExtract_LinksMeanTheImage(t *testing.T) {
	rootfs, left := extractBeside(t, []*tar.Header{
		symlink("bin", "usr/bin"),
		file("usr/bin/tool"),
		symlink("var/run", "/run"),
		file("run/state"),
		file("var/run/more"),
		symlink("etc/alternatives/java", "/usr/lib/jvm/java"),
		file("usr/lib/jvm/java"),
		symlink("etc/dangling", "/not/there"),
		hardLink("usr/bin/same", "usr/bin/tool"),
	}, map[string]string{"usr/bin/tool": "tool", "run/state": "state", "var/run/more": "more", "usr/lib/jvm/java": "java"})
	if len(left) != 0 {
		t.Errorf("left out: %v", left)
	}
	for path, want := range map[string]string{
		"bin/tool": "tool", "var/run/state": "state", "run/more": "more", "etc/alternatives/java": "java", "usr/bin/same": "tool",
	} {
		if got, err := os.ReadFile(filepath.Join(rootfs, path)); string(got) != want {
			t.Errorf("%s = %q (err %v), want %q", path, got, err, want)
		}
	}
	if _, err := os.Lstat(filepath.Join(rootfs, "etc/dangling")); err != nil {
		t.Errorf("a dangling link is no danger and was removed: %v", err)
	}
}

func TestExtract_LinkToItselfIsNotReported(t *testing.T) {
	rootfs, left := extractBeside(t, []*tar.Header{symlink("man/pam.7.gz", "pam.7.gz")}, nil)
	if len(left) != 0 {
		t.Errorf("left out: %v", left)
	}
	if _, err := os.Lstat(filepath.Join(rootfs, "man/pam.7.gz")); err == nil {
		t.Error("the link is still there")
	}
}

func TestExtract_FileOverHardLinkLeavesTheOther(t *testing.T) {
	dest := t.TempDir()
	first := buildTar(t, []*tar.Header{file("a"), hardLink("b", "a")}, map[string]string{"a": "old"})
	second := buildTar(t, []*tar.Header{file("b")}, map[string]string{"b": "new"})
	for _, data := range [][]byte{first, second} {
		if _, err := extract(bytes.NewReader(data), dest, defaultLimits); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := os.ReadFile(filepath.Join(dest, "a"))
	b, _ := os.ReadFile(filepath.Join(dest, "b"))
	if string(a) != "old" || string(b) != "new" {
		t.Errorf("a = %q, b = %q", a, b)
	}
}

func TestExtract_Limits(t *testing.T) {
	data := buildTar(t, []*tar.Header{file("big"), file("small")}, map[string]string{"big": strings.Repeat("x", 100), "small": "ok"})
	dest := t.TempDir()
	left, err := extract(bytes.NewReader(data), dest, limits{file: 50, total: 1 << 20})
	if err != nil || len(left) != 1 || !strings.HasPrefix(left[0], "big ") {
		t.Errorf("left %v, err %v", left, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "big")); err == nil {
		t.Error("a part of the file that is too large was kept")
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "small")); string(got) != "ok" {
		t.Errorf("small = %q", got)
	}

	var many []*tar.Header
	for i := range 10 {
		many = append(many, &tar.Header{Name: fmt.Sprintf("d%d/", i), Typeflag: tar.TypeDir})
	}
	if _, err := extract(bytes.NewReader(buildTar(t, many, nil)), t.TempDir(), limits{file: 50, total: 2048}); err == nil {
		t.Error("no error for more than the total")
	}
}

func TestLinkTarget(t *testing.T) {
	for _, tt := range []struct{ name, target, want string }{
		{"bin", "usr/bin", "usr/bin"},
		{"var/run", "/run", "../run"},
		{"a/b/c", "/x/../y", "../../y"},
		{"a/b", "../../../etc/x", "../etc/x"},
		{"a/b", "../c", "../c"},
		{"link", "/", "."},
	} {
		if got := linkTarget(tt.name, tt.target); got != tt.want {
			t.Errorf("linkTarget(%q, %q) = %q, want %q", tt.name, tt.target, got, tt.want)
		}
	}
}

// needsSymlinks skips a test on a Windows machine whose user may not make symbolic links.
func needsSymlinks(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		return
	}
	if err := os.Symlink("target", filepath.Join(t.TempDir(), "link")); err != nil {
		t.Skipf("symbolic links need a privilege on Windows: %v", err)
	}
}

// TestExtractLayers_NamesOfTheHost: read through mutate.Extract, which writes names with the
// separator of the host, a layer without entries for its directories is extracted whole.
func TestExtractLayers_NamesOfTheHost(t *testing.T) {
	old := stderr
	var out bytes.Buffer
	stderr = &out
	t.Cleanup(func() { stderr = old })
	image := func(headers []*tar.Header, data map[string]string) v1.Image {
		for _, h := range headers {
			h.Mode = 0o644
		}
		raw := buildTar(t, headers, data)
		layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil })
		if err != nil {
			t.Fatal(err)
		}
		img, err := mutate.AppendLayers(empty.Image, layer)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}

	dir := t.TempDir()
	if err := extractLayers(image([]*tar.Header{file("usr/lib/os-release"), file("var/lib/dpkg/status")},
		map[string]string{"usr/lib/os-release": "ID=debian", "var/lib/dpkg/status": "Package: a"}), dir, false); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"usr/lib/os-release": "ID=debian", "var/lib/dpkg/status": "Package: a"} {
		if got, err := os.ReadFile(filepath.Join(dir, p)); string(got) != want {
			t.Errorf("%s = %q, %v", p, got, err)
		}
	}

	needsSymlinks(t)
	dir = t.TempDir()
	if err := extractLayers(image([]*tar.Header{file("usr/lib/os-release"), symlink("usr/lib/beside", "os-release"), symlink("etc/absolute", "/usr/lib/os-release")},
		map[string]string{"usr/lib/os-release": "ID=debian"}), dir, false); err != nil {
		t.Fatal(err)
	}
	links := []string{"usr/lib/beside"}
	if runtime.GOOS == "windows" {
		// Elsewhere mutate.Extract leaves out a link with an absolute target. It does not take
		// one without a drive for absolute on Windows.
		links = append(links, "etc/absolute")
	}
	for _, p := range links {
		if got, err := os.ReadFile(filepath.Join(dir, p)); string(got) != "ID=debian" {
			t.Errorf("%s = %q, %v", p, got, err)
		}
	}
	if out.Len() > 0 {
		t.Errorf("output: %s", out.String())
	}
}

// TestExtract_BackslashesStayInside: on Windows a backslash in a name separates directories too, so
// a name can climb with them.
func TestExtract_BackslashesStayInside(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a backslash is an ordinary character here")
	}
	for name, headers := range map[string][]*tar.Header{
		"a climbing name":       {file(`..\outside\kept`)},
		"a name that climbs on": {file(`a\..\..\outside\kept`)},
		"a name with a drive":   {file(`C:\outside\kept`)},
		"through a link":        {symlink("link", `..\outside`), file(`link\kept`)},
		"reading a link":        {symlink("stolen", `..\outside\kept`)},
		"reading a hard link":   {hardLink("stolen", `..\outside\kept`)},
	} {
		t.Run(name, func(t *testing.T) {
			data := map[string]string{}
			for _, h := range headers {
				if h.Typeflag == tar.TypeReg {
					data[h.Name] = "image"
				}
			}
			rootfs, _ := extractBeside(t, headers, data)
			if got, _ := os.ReadFile(filepath.Join(rootfs, "stolen")); string(got) == "host" {
				t.Error("reads the host's file")
			}
		})
	}
}
