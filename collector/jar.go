package collector

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
)

// jarExcludeDirs lists directory names to skip during filesystem walk.
// The Maven and Gradle caches are excluded because their contents are already
// covered by the pom.xml / gradle.lockfile collectors, and including them would
// add thousands of duplicate entries.
var jarExcludeDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	".m2":          true,
	".gradle":      true,
}

const (
	// maxArchiveDepth limits recursion into nested archives. Depth 2 covers the
	// real-world layouts: war → WEB-INF/lib/*.jar and fat jar → BOOT-INF/lib/*.jar.
	maxArchiveDepth = 2
	// maxNestedInMemory is the largest nested archive read in memory. A larger one is unpacked to a
	// temporary file: a library that brings native code for every platform easily is (rocksdbjni).
	maxNestedInMemory = 64 << 20 // 64 MiB
	// maxMetadataSize caps the read of a single metadata entry (pom.properties,
	// pom.xml, MANIFEST.MF) — all of which are small in practice.
	maxMetadataSize = 4 << 20 // 4 MiB
)

// The limits below are for archives made to keep the collector busy or to fill the disk. They are
// far above any real one, and reaching one is reported like a file that could not be read.
// Variables for the tests.
var (
	// maxNestedArchiveSize caps one nested archive, so what the temporary directory must hold.
	maxNestedArchiveSize int64 = 1 << 30 // 1 GiB
	// maxNestedTotal caps all archives nested in one file, unpacked.
	maxNestedTotal int64 = 4 << 30 // 4 GiB
	// maxEntriesRead caps the entries read from one file, those of its nested archives included.
	// Only metadata and nested archives are read: how many classes there are does not matter, and
	// an application packed into one JAR easily has more than 20,000.
	maxEntriesRead = 20000
)

// archiveBudget is what is left of the limits for one file on disk.
type archiveBudget struct {
	entries int
	bytes   int64
}

var errTooManyEntries = errors.New("too many entries to read, so the rest was left out")

// take counts one entry to be read, and is false when there were too many.
func (b *archiveBudget) take() bool {
	b.entries--
	return b.entries >= 0
}

// JARCollector collects Java packages from built artifacts (JAR/WAR/EAR).
// Unlike the Maven and Gradle collectors it does not need build files, so it
// works on runtime container images that ship only compiled artifacts.
type JARCollector struct{}

func (c *JARCollector) Name() string { return "jar" }

func (c *JARCollector) Collect(scanPath string, verbose bool, isContainer bool) ([]inventory.Package, error) {
	var pkgs []inventory.Package

	err := filepath.WalkDir(scanPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != scanPath && (jarExcludeDirs[d.Name()] || skipWalkDir(p, scanPath)) {
				return fs.SkipDir
			}
			return nil
		}
		if !isJavaArchive(d.Name()) {
			return nil
		}

		found, err := parseJavaArchiveFile(p, verbose)
		if err != nil {
			noteUnread(verbose, "jar", p, err)
			return nil
		}
		pkgs = append(pkgs, found...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", scanPath, err)
	}

	if verbose {
		log.Printf("[jar] collected %d packages", len(pkgs))
	}
	return pkgs, nil
}

// parseJavaArchiveFile opens an archive on disk and extracts its packages.
func parseJavaArchiveFile(archivePath string, verbose bool) ([]inventory.Package, error) {
	f, err := safefile.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Streamed, so that a large fat JAR never has to be held in memory.
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return nil, err
	}
	digest := hex.EncodeToString(h.Sum(nil))

	zr, err := zip.NewReader(f, size)
	if err != nil {
		return nil, err
	}

	budget := &archiveBudget{entries: maxEntriesRead, bytes: maxNestedTotal}
	pkgs := parseJavaArchive(zr, archivePath, digest, 0, budget, verbose)
	if budget.entries < 0 {
		noteUnread(verbose, "jar", archivePath, errTooManyEntries)
	}
	return pkgs, nil
}

// mavenCoord is a groupId/artifactId/version triple read from an archive.
type mavenCoord struct {
	groupID    string
	artifactID string
	version    string
}

// parseJavaArchive extracts Java packages from an open archive, then recurses
// into any nested archives it contains.
//
// location is the display path of this archive. Nested archives are reported as
// "<outer>!/<inner entry>", the convention SBOM tools commonly use.
// digest is the SHA-256 of this archive's bytes.
func parseJavaArchive(zr *zip.Reader, location, digest string, depth int, budget *archiveBudget, verbose bool) []inventory.Package {
	// A shaded (uber) JAR embeds several META-INF/maven/{g}/{a}/ directories, so
	// coordinates and licenses are keyed by their directory to keep them paired.
	coordByDir := make(map[string]mavenCoord)
	licenseByDir := make(map[string]string)
	var manifest []byte
	var nested []*zip.File
	classes := classRoots{}

	for _, f := range zr.File {
		name := f.Name
		switch {
		case strings.HasPrefix(name, "META-INF/maven/") && strings.HasSuffix(name, "/pom.properties"):
			if !budget.take() {
				continue
			}
			data, err := readZipEntry(f, maxMetadataSize)
			if err != nil {
				continue
			}
			if g, a, v := parsePomProperties(data); g != "" && a != "" && v != "" {
				coordByDir[path.Dir(name)] = mavenCoord{g, a, v}
			}

		case strings.HasPrefix(name, "META-INF/maven/") && strings.HasSuffix(name, "/pom.xml"):
			if !budget.take() {
				continue
			}
			data, err := readZipEntry(f, maxMetadataSize)
			if err != nil {
				continue
			}
			if lic := parseEmbeddedPomLicense(data); lic != "" {
				licenseByDir[path.Dir(name)] = lic
			}

		case name == "META-INF/MANIFEST.MF":
			if budget.take() {
				manifest, _ = readZipEntry(f, maxMetadataSize)
			}

		case depth < maxArchiveDepth && isJavaArchive(name):
			nested = append(nested, f)

		default:
			classes.add(name)
		}
	}

	var pkgs []inventory.Package

	// META-INF/maven is authoritative — it is written by maven-archiver and
	// carries the real groupId.
	for dir, c := range coordByDir {
		pkgs = append(pkgs, newJARPackage(c, location, digest, licenseByDir[dir]))
	}

	// Without it, the manifest can hold a complete coordinate, and the file name an
	// artifact that advisories know. The manifest's title is often no artifactId
	// ("Netty/Codec/HTTP"), so the name goes first unless advisories know the title.
	if len(pkgs) == 0 {
		attrs := parseManifest(manifest)
		c := mavenCoord{attrs["Implementation-Vendor-Id"], attrs["Implementation-Title"], attrs["Implementation-Version"]}
		complete := c.groupID != "" && c.artifactID != "" && c.version != ""
		var found []mavenCoord
		if !complete || !slices.Contains(mavenGroups()[c.artifactID], c.groupID) {
			found = identifyJAR(location, attrs, classes)
		}
		for _, f := range found {
			p := newJARPackage(f, location, digest, "")
			p.IdentifiedBy = identifiedByFileName
			pkgs = append(pkgs, p)
		}
		if len(found) == 0 && complete {
			pkgs = append(pkgs, newJARPackage(c, location, digest, ""))
		}
	}

	for _, f := range nested {
		if !budget.take() {
			break
		}
		where := location + "!/" + f.Name
		nestedPkgs, err := parseNestedArchive(f, where, depth+1, budget, verbose)
		if err != nil {
			noteUnread(verbose, "jar", where, err)
			continue
		}
		pkgs = append(pkgs, nestedPkgs...)
	}

	if verbose && len(pkgs) > 0 {
		log.Printf("[jar] %s: extracted %d packages", location, len(pkgs))
	}
	return pkgs
}

// parseNestedArchive extracts the packages of an archive inside another.
func parseNestedArchive(f *zip.File, location string, depth int, budget *archiveBudget, verbose bool) ([]inventory.Package, error) {
	nested, size, digest, err := openNested(f, budget)
	if err != nil {
		return nil, err
	}
	defer nested.Close()
	zr, err := zip.NewReader(nested, size)
	if err != nil {
		return nil, err
	}
	return parseJavaArchive(zr, location, digest, depth, budget, verbose), nil
}

// openNested unpacks a nested archive, which a zip reader needs to jump about in: to memory, or to
// a temporary file when it is large. The file is gone once it is closed. digest is its SHA-256.
func openNested(f *zip.File, budget *archiveBudget) (r nestedArchive, size int64, digest string, err error) {
	limit := min(maxNestedArchiveSize, budget.bytes)
	if f.UncompressedSize64 > uint64(limit) {
		return nil, 0, "", fmt.Errorf("too large (%d bytes)", f.UncompressedSize64)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, 0, "", err
	}
	defer rc.Close()

	// The size an entry states is only a claim: no more than that is ever written.
	stated := int64(f.UncompressedSize64)
	h := sha256.New()
	in := io.TeeReader(io.LimitReader(rc, stated+1), h)
	if stated <= maxNestedInMemory {
		data, err := io.ReadAll(in)
		size = int64(len(data))
		r = memoryArchive{bytes.NewReader(data)}
		budget.bytes -= size
		if err != nil {
			return nil, 0, "", err
		}
	} else {
		tmp, err := newTempArchive()
		if err != nil {
			return nil, 0, "", err
		}
		size, err = io.Copy(tmp, in)
		budget.bytes -= size
		if err != nil {
			tmp.Close()
			return nil, 0, "", err
		}
		r = tmp
	}
	if size > stated {
		r.Close()
		return nil, 0, "", errors.New("larger than the archive says")
	}
	return r, size, hex.EncodeToString(h.Sum(nil)), nil
}

type nestedArchive interface {
	io.ReaderAt
	io.Closer
}

type memoryArchive struct{ *bytes.Reader }

func (memoryArchive) Close() error { return nil }

// tempArchive is a temporary file that is deleted when it is closed.
type tempArchive struct{ *os.File }

func newTempArchive() (tempArchive, error) {
	f, err := os.CreateTemp("", "heretix-jar-*")
	if err != nil {
		return tempArchive{}, err
	}
	// Elsewhere than on Windows the name can go at once, so nothing is left behind however the run
	// ends. On Windows this fails while the file is open, and Close deletes it.
	os.Remove(f.Name())
	return tempArchive{f}, nil
}

func (t tempArchive) Close() error {
	err := t.File.Close()
	if runtime.GOOS == "windows" {
		os.Remove(t.Name())
	}
	return err
}

// newJARPackage builds an inventory entry for one set of Maven coordinates.
// Direct is left nil: a compiled artifact carries no record of whether it was a
// declared dependency or pulled in transitively.
func newJARPackage(c mavenCoord, location, digest, license string) inventory.Package {
	return inventory.Package{
		Name:       c.groupID + ":" + c.artifactID,
		Version:    c.version,
		RawVersion: c.version,
		Ecosystem:  "Maven",
		Source:     "jar",
		Location:   location,
		Integrity:  "sha256:" + digest,
		License:    license,
	}
}

// parsePomProperties reads the coordinates that maven-archiver writes to
// META-INF/maven/{groupId}/{artifactId}/pom.properties.
func parsePomProperties(data []byte) (groupID, artifactID, version string) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "groupId":
			groupID = strings.TrimSpace(v)
		case "artifactId":
			artifactID = strings.TrimSpace(v)
		case "version":
			version = strings.TrimSpace(v)
		}
	}
	return groupID, artifactID, version
}

// parseEmbeddedPomLicense extracts the <licenses> block from a pom.xml embedded
// under META-INF/maven. It mirrors parsePomXmlLicenses in maven.go but reads a
// byte slice, since this pom lives inside a zip rather than on disk.
func parseEmbeddedPomLicense(data []byte) string {
	var pom struct {
		Licenses struct {
			License []struct {
				Name string `xml:"name"`
			} `xml:"license"`
		} `xml:"licenses"`
	}
	if err := xml.Unmarshal(data, &pom); err != nil {
		return ""
	}

	var names []string
	for _, l := range pom.Licenses.License {
		if l.Name != "" {
			names = append(names, l.Name)
		}
	}
	return strings.Join(names, " OR ")
}

// parseManifest reads the main section of a META-INF/MANIFEST.MF. The ones after it, each behind
// an empty line, are about a package or a file of the archive, not about the archive.
//
// Only Implementation-Vendor-Id is accepted as a groupId. OSGi headers such as
// Bundle-SymbolicName look like a groupId but frequently disagree with the real
// one, so they are ignored rather than guessed at.
func parseManifest(data []byte) map[string]string {
	attrs := make(map[string]string)
	var key, val string

	flush := func() {
		if key != "" {
			attrs[key] = val
		}
		key, val = "", ""
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break
		}
		// Manifests wrap at 72 bytes; a leading space continues the previous value.
		if strings.HasPrefix(line, " ") {
			val += line[1:]
			continue
		}
		flush()
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, val = strings.TrimSpace(k), strings.TrimSpace(v)
	}
	flush()

	return attrs
}

// readZipEntry reads one entry into memory. Entries declaring a size over limit
// are refused outright, and the LimitReader caps the read in case the header
// understates the real size.
func readZipEntry(f *zip.File, limit int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(limit) {
		return nil, fmt.Errorf("entry %s too large (%d bytes)", f.Name, f.UncompressedSize64)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// isJavaArchive reports whether name has a Java archive extension. WAR and EAR
// files are zips too — their nested jars carry the actual coordinates.
func isJavaArchive(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".ear":
		return true
	}
	return false
}
