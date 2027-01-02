package container

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// What is read of an image's build records, which whoever built the image wrote.
const (
	maxRecordSize  = 16 << 20 // a larger one is not read
	maxRecords     = 50
	maxBaseLookups = 10
	lookupTimeout  = 30 * time.Second
)

// transport carries the lookups of this file; tests put a registry of their own behind it.
var transport = remote.DefaultTransport

func remoteOptions(ctx context.Context, more ...remote.Option) []remote.Option {
	return append([]remote.Option{
		remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain), remote.WithTransport(transport),
	}, more...)
}

// UnknownBaseError says why the image another image is built on could not be told, in words for
// the user.
type UnknownBaseError struct{ Reason string }

func (e *UnknownBaseError) Error() string { return e.Reason }

func unknownBase(format string, args ...any) error {
	return &UnknownBaseError{Reason: fmt.Sprintf(format, args...)}
}

// Docker's official images, the names of https://github.com/docker-library/official-images.
// An image in the daemon named "postgres:17" can be that one or the user's own "myapp:1": this
// list tells them apart without asking Docker Hub about a name that is the user's own.
//
//go:embed officialimages.txt
var officialImageNames string

func isOfficialImage(tag name.Tag) bool {
	repo, ok := strings.CutPrefix(tag.RepositoryStr(), "library/")
	return ok && onDockerHub(tag) && slices.Contains(strings.Fields(officialImageNames), repo)
}

func onDockerHub(ref name.Reference) bool {
	return ref.Context().RegistryStr() == name.DefaultRegistry
}

// FindBase tells which image an image is built on, as the tag a rebuild would take ("node:22-slim").
//
// The build record (SLSA provenance) BuildKit adds to an image names the images the build used, those
// of other stages too; the one whose layers the image starts with is its base. The record is whatever
// the image's maker wrote, so it only makes this host ask Docker Hub: a base elsewhere (a private
// registry, an address inside the network) is named in the error and not contacted.
//
// An official image of Docker used as it is has itself for a base: a newer build of its tag is what
// there is to move to.
func FindBase(ctx context.Context, imageRef string, info Info) (string, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return "", fmt.Errorf("invalid image reference %q: %w", imageRef, err)
	}
	used, err := recordedImages(ctx, ref, info)
	if err != nil {
		return "", unknownBase("its build record could not be read (%s)", shortError(err))
	}
	if base, err := matchingBase(ctx, used, info); base != "" || err != nil {
		return base, err
	}
	if tag, ok := ref.(name.Tag); ok && isOfficialImage(tag) {
		return shortTag(tag), nil
	}
	if len(used) == 0 {
		return "", unknownBase("it has no build record that names it")
	}
	if elsewhere := namesElsewhere(used); len(elsewhere) > 0 {
		return "", unknownBase("its build used images outside Docker Hub, which are not looked up unless you name one: %s", strings.Join(elsewhere, ", "))
	}
	return "", unknownBase("none of the images its build record names is the one it starts with")
}

// usedImage is an image a build used: the tag it was asked for by, and the digest it had then.
type usedImage struct {
	tag    name.Tag
	hasTag bool // false for FROM node@sha256:..., which names no tag to look for a newer build of
	digest string
}

// matchingBase is the used image on Docker Hub whose layers the image starts with; of two, the one
// with more layers ("debian" and "node" built on it). "" when there is none.
func matchingBase(ctx context.Context, used []usedImage, info Info) (string, error) {
	platform, err := parsePlatform(info.Platform)
	if err != nil {
		return "", nil
	}
	var best usedImage
	most, lookups := 0, 0
	for _, u := range used {
		if !onDockerHub(u.tag) || u.digest == "" {
			continue
		}
		if lookups++; lookups > maxBaseLookups {
			break
		}
		layers, err := layersOf(ctx, u.tag.Context().Digest(u.digest), *platform)
		if err != nil {
			continue // deleted, or not for everyone: it cannot be confirmed
		}
		if n := len(layers); n > most && n <= len(info.layers) && slices.Equal(layers, info.layers[:n]) {
			best, most = u, n
		}
	}
	switch {
	case most == 0:
		return "", nil
	case !best.hasTag:
		return "", unknownBase("it is built on %s by digest, without a tag to look for a newer build of", strings.TrimSuffix(shortTag(best.tag), ":latest"))
	}
	return shortTag(best.tag), nil
}

func layersOf(ctx context.Context, ref name.Reference, platform v1.Platform) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	img, err := remote.Image(ref, remoteOptions(ctx, remote.WithPlatform(platform))...)
	if err != nil {
		return nil, err
	}
	return layerIDs(img), nil
}

// layerIDs are the digests of an image's unpacked layers, which stay the same wherever it is stored.
func layerIDs(img v1.Image) []string {
	cf, err := img.ConfigFile()
	if err != nil || cf == nil {
		return nil
	}
	ids := make([]string, 0, len(cf.RootFS.DiffIDs))
	for _, d := range cf.RootFS.DiffIDs {
		ids = append(ids, d.String())
	}
	return ids
}

// recordedImages are the images the build records of an image name, for its platform.
func recordedImages(ctx context.Context, ref name.Reference, info Info) ([]usedImage, error) {
	var records [][]byte
	var err error
	if info.FromRegistry {
		records, err = registryRecords(ctx, ref)
	} else {
		records, err = daemonRecords(ctx, ref)
		// A daemon that does not keep records: the image's own registry may have it. Not Docker Hub,
		// where every image without a registry in its name would be looked for, the user's own too.
		if err == nil && len(records) == 0 && !onDockerHub(ref) {
			records, _ = registryRecords(ctx, ref)
		}
	}
	if err != nil {
		return nil, err
	}
	var used []usedImage
	for _, r := range records {
		for _, u := range imagesInRecord(r, info.Platform) {
			if !slices.Contains(used, u) {
				used = append(used, u)
			}
		}
	}
	return used, nil
}

// daemonRecords reads the build records out of the image the Docker daemon exports. Only a daemon
// with the containerd image store keeps them.
func daemonRecords(ctx context.Context, ref name.Reference) ([][]byte, error) {
	c, err := dockerClient()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	rc, err := c.ImageSave(ctx, []string{ref.Name()})
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return recordsInExport(rc)
}

func recordsInExport(r io.Reader) ([][]byte, error) {
	var records [][]byte
	tr := tar.NewReader(r)
	for len(records) < maxRecords {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size > maxRecordSize || !strings.HasPrefix(hdr.Name, "blobs/") {
			continue
		}
		// A record is JSON; a layer of the same size is not worth reading whole.
		first := make([]byte, 1)
		if _, err := io.ReadFull(tr, first); err != nil || first[0] != '{' {
			continue
		}
		rest, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		if b := append(first, rest...); bytes.Contains(b, []byte("slsa.dev/provenance")) {
			records = append(records, b)
		}
	}
	return records, nil
}

// registryRecords reads the build records kept next to an image in its registry.
func registryRecords(ctx context.Context, ref name.Reference) ([][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	desc, err := remote.Get(ref, remoteOptions(ctx)...)
	if err != nil {
		return nil, err
	}
	if !desc.MediaType.IsIndex() {
		return nil, nil
	}
	index, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, err
	}
	var records [][]byte
	seen := 0
	for _, m := range manifest.Manifests {
		if m.Annotations["vnd.docker.reference.type"] != "attestation-manifest" {
			continue
		}
		if seen++; seen > maxRecords {
			break
		}
		img, err := index.Image(m.Digest)
		if err != nil {
			return nil, err
		}
		layers, err := img.Layers()
		if err != nil {
			return nil, err
		}
		for _, l := range layers {
			size, err := l.Size()
			if err != nil || size > maxRecordSize || len(records) >= maxRecords {
				continue
			}
			rc, err := l.Compressed()
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxRecordSize))
			rc.Close()
			if err != nil {
				return nil, err
			}
			if bytes.Contains(b, []byte("slsa.dev/provenance")) {
				records = append(records, b)
			}
		}
	}
	return records, nil
}

type recordMaterial struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest"`
}

// imagesInRecord are the images one build record (SLSA 0.2 or 1) names for a platform, as
// "pkg:docker/node@22-slim?digest=sha256:...&platform=linux%2Farm64".
func imagesInRecord(record []byte, platform string) []usedImage {
	var r struct {
		Predicate struct {
			Materials       []recordMaterial `json:"materials"`
			BuildDefinition struct {
				ResolvedDependencies []recordMaterial `json:"resolvedDependencies"`
			} `json:"buildDefinition"`
		} `json:"predicate"`
	}
	if json.Unmarshal(record, &r) != nil {
		return nil
	}
	var used []usedImage
	for _, m := range append(r.Predicate.Materials, r.Predicate.BuildDefinition.ResolvedDependencies...) {
		if u, ok := imageOfMaterial(m, platform); ok {
			used = append(used, u)
		}
	}
	return used
}

func imageOfMaterial(m recordMaterial, platform string) (usedImage, bool) {
	rest, ok := strings.CutPrefix(m.URI, "pkg:docker/")
	if !ok {
		return usedImage{}, false
	}
	rest, query, _ := strings.Cut(rest, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return usedImage{}, false
	}
	if p := values.Get("platform"); p != "" && !samePlatform(p, platform) {
		return usedImage{}, false
	}
	repo, tag, hasTag := strings.Cut(rest, "@")
	if repo, err = url.PathUnescape(repo); err != nil {
		return usedImage{}, false
	}
	if tag, err = url.PathUnescape(tag); err != nil {
		return usedImage{}, false
	}
	// The images Docker builds its official ones in: an intermediate step, not an image to build on.
	if strings.HasPrefix(repo, "oisupport/staging-") {
		return usedImage{}, false
	}
	full := repo
	if hasTag {
		full += ":" + tag
	}
	t, err := name.NewTag(full)
	if err != nil {
		return usedImage{}, false
	}
	digest := values.Get("digest")
	if digest == "" && m.Digest["sha256"] != "" {
		digest = "sha256:" + m.Digest["sha256"]
	}
	if digest != "" {
		if _, err := v1.NewHash(digest); err != nil {
			return usedImage{}, false
		}
	}
	return usedImage{tag: t, hasTag: hasTag, digest: digest}, true
}

// samePlatform compares two platforms, a variant only where both have one.
func samePlatform(a, b string) bool {
	x, y := strings.Split(a, "/"), strings.Split(b, "/")
	n := min(len(x), len(y))
	return n >= 2 && slices.Equal(x[:n], y[:n])
}

func namesElsewhere(used []usedImage) []string {
	var names []string
	for _, u := range used {
		if n := shortTag(u.tag); !onDockerHub(u.tag) && !slices.Contains(names, n) && len(names) < 5 {
			names = append(names, n)
		}
	}
	return names
}

// shortTag writes a tag as a Dockerfile would: "node:22-slim", "grafana/grafana:12", "ghcr.io/x/y:1".
func shortTag(t name.Tag) string {
	s := t.Name()
	if onDockerHub(t) {
		s = strings.TrimPrefix(strings.TrimPrefix(s, name.DefaultRegistry+"/"), "library/")
	}
	return s
}

// TagToRebuildOn is the tag of a base image the user named, in a Dockerfile's FROM or by itself. A
// digest is left out (node:22@sha256:... is node:22): it is what keeps a rebuild on the old build.
func TagToRebuildOn(base string) (string, error) {
	withoutDigest, _, pinned := strings.Cut(base, "@")
	tag, err := name.NewTag(withoutDigest)
	if err != nil {
		return "", fmt.Errorf("invalid image reference %q: %w", base, err)
	}
	if last := withoutDigest[strings.LastIndex(withoutDigest, "/")+1:]; pinned && !strings.Contains(last, ":") {
		return "", unknownBase("%s has a digest and no tag to look for a newer build of", base)
	}
	return shortTag(tag), nil
}

// ExtractNewest extracts the build of a tag its registry has now, for a platform. The Docker daemon
// is not asked: what it has under that name is what was pulled some day.
func ExtractNewest(ctx context.Context, tag, platform string, verbose bool) (string, Info, func(), error) {
	ref, err := name.NewTag(tag)
	if err != nil {
		return "", Info{}, nil, fmt.Errorf("invalid image reference %q: %w", tag, err)
	}
	want, err := parsePlatform(platform)
	if err != nil {
		return "", Info{}, nil, errors.New("the image does not say which platform it is for")
	}
	img, err := remote.Image(ref, remoteOptions(ctx, remote.WithPlatform(*want))...)
	if err != nil {
		return "", Info{}, nil, err
	}
	return extractImage(img, Info{FromRegistry: true}, verbose)
}
