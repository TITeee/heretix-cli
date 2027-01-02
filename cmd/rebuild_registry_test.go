package cmd

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/container"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

const rebuildPlatform = "linux/amd64"

func debianFiles(libssl string) map[string]string {
	return map[string]string{
		"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status": "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: " + libssl + "\n\n" +
			"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:1.2.13\n\n",
	}
}

// rebuildRegistry is a registry on this machine holding the named images, and its host.
func rebuildRegistry(t *testing.T, images map[string]map[string]string) string {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir()) // no credentials of this machine
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	for ref, files := range images {
		tag, err := name.NewTag(host + "/" + ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(tag, imageOf(t, files)); err != nil {
			t.Fatal(err)
		}
	}
	return host
}

func imageOf(t *testing.T, files map[string]string) v1.Image {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for path, content := range files {
		if err := w.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf.Bytes())), nil })
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", "amd64"
	cf.Created = v1.Time{Time: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)}
	if img, err = mutate.ConfigFile(img, cf); err != nil {
		t.Fatal(err)
	}
	return img
}

func inventoryOf(t *testing.T, files map[string]string) *inventory.Inventory {
	t.Helper()
	root := t.TempDir()
	for path, content := range files {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := collector.CollectAll(root, nil, false, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// rebuildRun sets the flags and keeps what is printed. The extracted images go to a directory of
// the test's own, which has to be empty at its end.
func rebuildRun(t *testing.T, image, newestBase, dockerfile string) *bytes.Buffer {
	t.Helper()
	oldImage, oldBase, oldFile, oldErr := collectImage, collectNewestBase, collectDockerfile, stderr
	var out bytes.Buffer
	collectImage, collectNewestBase, collectDockerfile, stderr = image, newestBase, dockerfile, &out
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp) // Windows
	t.Cleanup(func() {
		collectImage, collectNewestBase, collectDockerfile, stderr = oldImage, oldBase, oldFile, oldErr
		if left, _ := filepath.Glob(filepath.Join(tmp, "heretix-rootfs-*")); len(left) > 0 {
			t.Errorf("extracted images left behind: %v", left)
		}
	})
	return &out
}

func dockerfileOf(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCheckRebuild_RecordsTheNewestBase: the base is the one the user names, or the Dockerfile's
// last FROM, and only the packages that are another version there are marked.
func TestCheckRebuild_RecordsTheNewestBase(t *testing.T) {
	host := rebuildRegistry(t, map[string]map[string]string{"node:22": debianFiles("3.0.9"), "golang:1": debianFiles("9.9.9")})
	base := host + "/node:22"
	for name, flags := range map[string][2]string{
		"named":      {base, ""},
		"dockerfile": {"", dockerfileOf(t, "FROM "+host+"/golang:1 AS build\nFROM "+base+"\nRUN true\n")},
	} {
		t.Run(name, func(t *testing.T) {
			out := rebuildRun(t, "app:1", flags[0], flags[1])
			inv := inventoryOf(t, debianFiles("3.0.1"))
			intr, ctx := newTestHandler()
			if err := checkRebuild(ctx, intr, inv, container.Info{Platform: rebuildPlatform}, nil); err != nil {
				t.Fatal(err)
			}
			if inv.NewestBase == nil || inv.NewestBase.Name != base || inv.NewestBase.Built.Year() != 2026 {
				t.Fatalf("newest base = %+v\n%s", inv.NewestBase, out)
			}
			got := map[string]string{}
			for _, p := range inv.Packages {
				if p.InNewestBase != nil {
					got[p.Name] = p.InNewestBase.Version
				}
			}
			if len(got) != 1 || got["libssl3"] != "3.0.9" {
				t.Errorf("packages with another version = %v", got)
			}
			if !strings.Contains(out.String(), "built 2026-12-19: 1 of this image's packages") {
				t.Errorf("output: %s", out)
			}
		})
	}
}

// TestCheckRebuild_GoesOnWithout: what cannot be looked up is said, and is no reason to lose the SBOM.
func TestCheckRebuild_GoesOnWithout(t *testing.T) {
	alpine := map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.25.0\n"}
	broken := map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n", "lib/apk/db/installed/x": "", "var/lib/dpkg/status/x": ""}
	host := rebuildRegistry(t, map[string]map[string]string{"alpine:3": alpine, "broken:1": broken, "app:1": debianFiles("3.0.1")})
	for name, c := range map[string]struct{ base, dockerfile, want string }{
		"no such tag":        {host + "/node:23", "", "could not read"},
		"from scratch":       {"", "FROM scratch\n", "starts from scratch"},
		"digest, no tag":     {"", "FROM node@sha256:" + strings.Repeat("a", 64) + "\n", "no tag"},
		"base not told":      {"", "", "could not tell which image"},
		"another OS":         {"", "FROM " + host + "/alpine:3\n", "they are not compared"},
		"packages not read":  {host + "/broken:1", "", "written without it"},
		"no such Dockerfile": {"", "missing", "could not tell which image"},
	} {
		t.Run(name, func(t *testing.T) {
			file := ""
			if c.dockerfile == "missing" {
				file = filepath.Join(t.TempDir(), "Dockerfile")
			} else if c.dockerfile != "" {
				file = dockerfileOf(t, c.dockerfile)
			}
			out := rebuildRun(t, host+"/app:1", c.base, file)
			inv := inventoryOf(t, debianFiles("3.0.1"))
			intr, ctx := newTestHandler()
			if err := checkRebuild(ctx, intr, inv, container.Info{Platform: rebuildPlatform}, nil); err != nil {
				t.Fatalf("the run failed: %v", err)
			}
			if inv.NewestBase != nil {
				t.Errorf("newest base = %+v", inv.NewestBase)
			}
			if !strings.Contains(out.String(), "Warning: --check-rebuild") || !strings.Contains(out.String(), c.want) {
				t.Errorf("output lacks %q: %s", c.want, out)
			}
		})
	}
}

func TestCheckRebuild_NamedBaseOfAnotherOS(t *testing.T) {
	host := rebuildRegistry(t, map[string]map[string]string{
		"alpine:3": {"etc/os-release": "ID=alpine\nVERSION_ID=3.25.0\n"},
		"static:1": {"app/readme": "no os-release"},
	})
	for base, want := range map[string]string{"/alpine:3": "is alpine", "/static:1": "is without a Linux distribution"} {
		rebuildRun(t, "app:1", host+base, "")
		inv := inventoryOf(t, debianFiles("3.0.1"))
		intr, ctx := newTestHandler()
		err := checkRebuild(ctx, intr, inv, container.Info{Platform: rebuildPlatform}, nil)
		if err == nil || !strings.Contains(err.Error(), want) || inv.NewestBase != nil {
			t.Errorf("%s: err = %v, newest base = %+v", base, err, inv.NewestBase)
		}
	}
}

// TestCheckRebuild_Interrupted: Ctrl+C during a lookup ends the run; it is not "could not be read".
func TestCheckRebuild_Interrupted(t *testing.T) {
	host := rebuildRegistry(t, map[string]map[string]string{"node:22": debianFiles("3.0.9")})
	for name, base := range map[string]string{"reading the base": host + "/node:22", "looking for it": ""} {
		t.Run(name, func(t *testing.T) {
			out := rebuildRun(t, host+"/app:1", base, "")
			intr, ctx := newTestHandler()
			intr.cancel()
			err := checkRebuild(ctx, intr, inventoryOf(t, debianFiles("3.0.1")), container.Info{Platform: rebuildPlatform}, nil)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v\n%s", err, out)
			}
		})
	}
}

// TestCollect_NewestBaseImpliesTheCheck: the whole command, from the flag to the SBOM.
func TestCollect_NewestBaseImpliesTheCheck(t *testing.T) {
	host := rebuildRegistry(t, map[string]map[string]string{"app:1": debianFiles("3.0.1"), "node:22": debianFiles("3.0.9")})
	out := rebuildRun(t, host+"/app:1", host+"/node:22", "")
	old := collectOutput
	t.Cleanup(func() { collectOutput = old })
	collectOutput = filepath.Join(t.TempDir(), "app.json")
	if err := collectCmd.RunE(collectCmd, nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	raw, err := os.ReadFile(collectOutput)
	if err != nil {
		t.Fatal(err)
	}
	type props []struct{ Name, Value string }
	var bom struct {
		Metadata   struct{ Component struct{ Properties props } }
		Components []struct {
			Name       string
			Properties props
		}
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	value := func(ps props, name string) string {
		for _, p := range ps {
			if p.Name == name {
				return p.Value
			}
		}
		return ""
	}
	if got := value(bom.Metadata.Component.Properties, "heretix:newest-base"); got != host+"/node:22" {
		t.Errorf("newest base = %q", got)
	}
	for _, c := range bom.Components {
		want := map[string]string{"libssl3": "3.0.9"}[c.Name]
		if got := value(c.Properties, "heretix:newest-base-version"); got != want {
			t.Errorf("%s in the newest base = %q, want %q", c.Name, got, want)
		}
	}
}
