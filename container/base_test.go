package container

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
)

const arm = "linux/arm64"

// fakeHub answers for every registry, and keeps what was asked of which host.
type fakeHub struct {
	server *url.URL
	mu     sync.Mutex
	asked  []string // "index.docker.io/v2/library/node/manifests/22-slim"
}

func (f *fakeHub) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.asked = append(f.asked, r.URL.Host+r.URL.Path)
	f.mu.Unlock()
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = f.server.Scheme, f.server.Host
	return http.DefaultTransport.RoundTrip(r)
}

func (f *fakeHub) askedOf(part string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.asked, func(a string) bool { return strings.Contains(a, part) })
}

func newFakeHub(t *testing.T) *fakeHub {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir()) // no credentials of this machine
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeHub{server: u}
	old := transport
	transport = f
	t.Cleanup(func() { transport = old })
	return f
}

// push puts an image on the fake registry and returns its digest.
func push(t *testing.T, ref string, img v1.Image) string {
	t.Helper()
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img, remote.WithTransport(transport)); err != nil {
		t.Fatal(err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

// builtOn is a new image: layers of its own on top of another image.
func builtOn(t *testing.T, base v1.Image, layers int) v1.Image {
	t.Helper()
	for range layers {
		l, err := random.Layer(64, "application/vnd.docker.image.rootfs.diff.tar.gzip")
		if err != nil {
			t.Fatal(err)
		}
		if base, err = mutate.AppendLayers(base, l); err != nil {
			t.Fatal(err)
		}
	}
	cf, err := base.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", "arm64"
	if base, err = mutate.ConfigFile(base, cf); err != nil {
		t.Fatal(err)
	}
	return base
}

func infoOf(img v1.Image) Info {
	return Info{Platform: arm, FromRegistry: true, layers: layerIDs(img)}
}

func material(image, digest string) string {
	return fmt.Sprintf(`{"uri":"pkg:docker/%s?platform=linux%%2Farm64","digest":{"sha256":%q}}`, image, strings.TrimPrefix(digest, "sha256:"))
}

func record(materials ...string) string {
	return `{"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"materials":[` + strings.Join(materials, ",") + `]}}`
}

// pushWithRecord puts an image on the fake registry the way BuildKit does, with a build record.
func pushWithRecord(t *testing.T, ref string, img v1.Image, rec string) {
	t.Helper()
	att, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte(rec), "application/vnd.in-toto+json"))
	if err != nil {
		t.Fatal(err)
	}
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{
			Platform:    &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"},
		}},
	)
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(r, index, remote.WithTransport(transport)); err != nil {
		t.Fatal(err)
	}
}

func reasonOf(t *testing.T, err error) string {
	t.Helper()
	var unknown *UnknownBaseError
	if !errors.As(err, &unknown) {
		t.Fatalf("error = %v, want an UnknownBaseError", err)
	}
	return unknown.Reason
}

// TestFindBase_TakesTheFinalStage: the record names the images of every stage, and only the layers
// say which one the image starts with; of two, the one built on the other.
func TestFindBase_TakesTheFinalStage(t *testing.T) {
	newFakeHub(t)
	debian := builtOn(t, empty.Image, 1)
	node := builtOn(t, debian, 2)
	golang := builtOn(t, empty.Image, 3)
	app := builtOn(t, node, 2)
	pushWithRecord(t, "me/app:1", app, record(
		material("golang@1.27", push(t, "golang:1.27", golang)),
		material("debian@13", push(t, "debian:13", debian)),
		material("node@22-slim", push(t, "node:22-slim", node)),
	))
	got, err := FindBase(context.Background(), "me/app:1", infoOf(app))
	if err != nil || got != "node:22-slim" {
		t.Errorf("FindBase = %q, %v, want node:22-slim", got, err)
	}
}

// TestFindBase_RecordCannotChooseTheHost is the abuse case: whoever made the image wrote the
// record, and could name an address this host reaches and they do not.
func TestFindBase_RecordCannotChooseTheHost(t *testing.T) {
	hub := newFakeHub(t)
	app := builtOn(t, empty.Image, 2)
	digest := "sha256:" + strings.Repeat("a", 64)
	pushWithRecord(t, "me/app:1", app, record(
		material("registry.corp.example/team/base@1", digest),
		material("169.254.169.254/latest/meta-data@1", digest),
		material("localhost%3A5000/x@1", digest),
	))
	hub.asked = nil // the pushes
	_, err := FindBase(context.Background(), "me/app:1", infoOf(app))
	if len(hub.asked) == 0 {
		t.Error("the image's record was not read")
	}
	if r := reasonOf(t, err); !strings.Contains(r, "registry.corp.example/team/base:1") {
		t.Errorf("the reason does not name the base to check by hand: %s", r)
	}
	for _, a := range hub.asked {
		if !strings.HasPrefix(a, name.DefaultRegistry+"/") {
			t.Errorf("asked %s because of the record", a)
		}
	}
}

// TestFindBase_ManyImagesInTheRecord: a record naming thousands does not make as many requests.
func TestFindBase_ManyImagesInTheRecord(t *testing.T) {
	hub := newFakeHub(t)
	app := builtOn(t, empty.Image, 1)
	var many []string
	for i := range 500 {
		many = append(many, material(fmt.Sprintf("victim/image%d@1", i), fmt.Sprintf("sha256:%064d", i)))
	}
	pushWithRecord(t, "me/app:1", app, record(many...))
	if _, err := FindBase(context.Background(), "me/app:1", infoOf(app)); err == nil {
		t.Error("a base was found")
	}
	repos := map[string]bool{}
	for _, a := range hub.asked {
		if strings.Contains(a, "/victim/") {
			repos[a] = true
		}
	}
	if len(repos) > maxBaseLookups {
		t.Errorf("%d images were looked up, want at most %d", len(repos), maxBaseLookups)
	}
}

func TestFindBase_OfficialImage(t *testing.T) {
	newFakeHub(t)
	img := builtOn(t, empty.Image, 1)
	digest := "sha256:" + strings.Repeat("b", 64)
	pushWithRecord(t, "postgres:17", img, record(material("oisupport/staging-arm64v8@abc", digest)))
	got, err := FindBase(context.Background(), "postgres:17", infoOf(img))
	if err != nil || got != "postgres:17" {
		t.Errorf("FindBase = %q, %v, want postgres:17", got, err)
	}
	for ref, want := range map[string]bool{"postgres:17": true, "myapp:1": false, "me/postgres:17": false, "ghcr.io/library/postgres:17": false} {
		tag, err := name.NewTag(ref)
		if err != nil {
			t.Fatal(err)
		}
		if isOfficialImage(tag) != want {
			t.Errorf("isOfficialImage(%s) = %v", ref, !want)
		}
	}
}

func TestFindBase_Unknown(t *testing.T) {
	newFakeHub(t)
	node := builtOn(t, empty.Image, 1)
	app := builtOn(t, node, 1)
	digest := push(t, "node:22", node)

	pushWithRecord(t, "me/pinned:1", app, record(material("node", digest)))
	_, err := FindBase(context.Background(), "me/pinned:1", infoOf(app))
	if r := reasonOf(t, err); !strings.Contains(r, "node by digest, without a tag") {
		t.Errorf("by digest only: %s", r)
	}

	push(t, "me/plain:1", app)
	_, err = FindBase(context.Background(), "me/plain:1", infoOf(app))
	if r := reasonOf(t, err); !strings.Contains(r, "no build record") {
		t.Errorf("no record: %s", r)
	}

	// The record says node, and the image does not start with it.
	other := builtOn(t, empty.Image, 2)
	pushWithRecord(t, "me/forged:1", other, record(material("node@22", digest)))
	if got, err := FindBase(context.Background(), "me/forged:1", infoOf(other)); got != "" || err == nil {
		t.Errorf("a base the layers do not confirm was taken: %q", got)
	}
}

// TestRecordedImages_OwnNameIsNotSentToDockerHub: a local image named "team/app" may be nobody's
// business; Docker Hub is where every name without a registry would be looked up.
func TestRecordedImages_OwnNameIsNotSentToDockerHub(t *testing.T) {
	hub := newFakeHub(t)
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-tar")
		_, _ = w.Write(buildTar(t, nil, nil)) // an export without build records
	}))
	t.Cleanup(daemon.Close)
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(daemon.URL, "http://"))

	info := Info{Platform: arm, layers: []string{"sha256:x"}}
	_, err := FindBase(context.Background(), "team/secret-project:1", info)
	if r := reasonOf(t, err); !strings.Contains(r, "no build record") {
		t.Errorf("reason = %s", r)
	}
	if hub.askedOf("secret-project") {
		t.Errorf("the image's own name was sent: %v", hub.asked)
	}
	// Its own registry, named in the reference, already knows it.
	_, _ = FindBase(context.Background(), "ghcr.io/team/app:1", info)
	if !hub.askedOf("ghcr.io/v2/team/app/") {
		t.Errorf("the image's own registry was not asked: %v", hub.asked)
	}
}

func TestRecordsInExport(t *testing.T) {
	rec := record(material("node@22", "sha256:"+strings.Repeat("c", 64)))
	data := buildTar(t, []*tar.Header{
		{Name: "index.json", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "blobs/sha256/layer", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "blobs/sha256/empty", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "blobs/sha256/record", Typeflag: tar.TypeReg, Mode: 0o644},
	}, map[string]string{"index.json": "{}", "blobs/sha256/layer": "\x1f\x8b slsa.dev/provenance", "blobs/sha256/empty": "", "blobs/sha256/record": rec})
	got, err := recordsInExport(bytes.NewReader(data))
	if err != nil || len(got) != 1 || string(got[0]) != rec {
		t.Errorf("records = %q, %v", got, err)
	}
}

func TestImagesInRecord(t *testing.T) {
	d := strings.Repeat("d", 64)
	v1Record := `{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"resolvedDependencies":[` +
		material("ghcr.io/x/y@2", d) + `,` +
		`{"uri":"pkg:docker/node@22-slim?digest=sha256:` + d + `&platform=linux%2Farm64%2Fv8"},` +
		`{"uri":"pkg:docker/node@22-slim?platform=linux%2Famd64"},` +
		`{"uri":"pkg:docker/BAD%20NAME@1"},{"uri":"pkg:docker/node@22%0Aslim"},{"uri":"pkg:docker/node@1?digest=sha256:../../x"},` +
		`{"uri":"pkg:docker/%zz@1"},{"uri":"https://github.com/x/y"}]}}}`
	got := imagesInRecord([]byte(v1Record), arm)
	var names []string
	for _, u := range got {
		names = append(names, shortTag(u.tag)+" "+u.digest[:10])
	}
	if want := []string{"ghcr.io/x/y:2 sha256:ddd", "node:22-slim sha256:ddd"}; !slices.Equal(names, want) {
		t.Errorf("images = %q, want %q", names, want)
	}
	for _, bad := range []string{"", "[]", "{", `{"predicate":"x"}`, `{"predicate":{"materials":{}}}`} {
		if got := imagesInRecord([]byte(bad), arm); len(got) != 0 {
			t.Errorf("imagesInRecord(%q) = %v", bad, got)
		}
	}
}

func TestTagToRebuildOn(t *testing.T) {
	d := "@sha256:" + strings.Repeat("e", 64)
	for in, want := range map[string]string{
		"node:22-slim": "node:22-slim", "node": "node:latest", "docker.io/library/node:22": "node:22",
		"node:22" + d: "node:22", "localhost:5000/base:1": "localhost:5000/base:1", "me/app:1": "me/app:1",
	} {
		if got, err := TagToRebuildOn(in); err != nil || got != want {
			t.Errorf("TagToRebuildOn(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"node" + d, "localhost:5000/base" + d, "Not An Image", ""} {
		if got, err := TagToRebuildOn(bad); err == nil {
			t.Errorf("TagToRebuildOn(%q) = %q, want an error", bad, got)
		}
	}
}

// TestExtractNewest: the registry's build of the tag for the image's platform, with when it was built.
func TestExtractNewest(t *testing.T) {
	newFakeHub(t)
	push(t, "node:22", builtOn(t, empty.Image, 1))
	dir, info, cleanup, err := ExtractNewest(context.Background(), "node:22", arm, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if dir == "" || info.Platform != arm || !info.FromRegistry {
		t.Errorf("info = %+v", info)
	}
	if _, _, _, err := ExtractNewest(context.Background(), "node:23", arm, false); err == nil {
		t.Error("a tag that does not exist was extracted")
	}
	if _, _, _, err := ExtractNewest(context.Background(), "node:22", "", false); err == nil {
		t.Error("an image of an unknown platform was compared")
	}
}

// TestBuildRecords_Limits: whoever built an image wrote its records, so neither their size nor their
// number decides how much is read.
func TestBuildRecords_Limits(t *testing.T) {
	newFakeHub(t)
	node := builtOn(t, empty.Image, 1)
	app := builtOn(t, node, 1)
	rec := record(material("node@22", push(t, "node:22", node)))
	large := rec + strings.Repeat(" ", maxRecordSize)

	pushWithRecord(t, "me/large:1", app, large)
	ref, err := name.ParseReference("me/large:1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := registryRecords(context.Background(), ref); err != nil || len(got) != 0 {
		t.Errorf("registry: %d records read over the size limit, %v", len(got), err)
	}

	headers := []*tar.Header{{Name: "blobs/sha256/large", Typeflag: tar.TypeReg, Mode: 0o644}}
	contents := map[string]string{"blobs/sha256/large": large}
	for i := range maxRecords + 20 {
		n := fmt.Sprintf("blobs/sha256/%d", i)
		headers = append(headers, &tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644})
		contents[n] = rec
	}
	got, err := recordsInExport(bytes.NewReader(buildTar(t, headers, contents)))
	if err != nil || len(got) != maxRecords || slices.ContainsFunc(got, func(b []byte) bool { return len(b) > maxRecordSize }) {
		t.Errorf("export: %d records, %v; want the first %d, without the large one", len(got), err, maxRecords)
	}
}
