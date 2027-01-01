package collector

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

type entry struct {
	name string
	data []byte
}

func pomProperties(artifact string) entry {
	return entry{"META-INF/maven/g/" + artifact + "/pom.properties", []byte("groupId=g\nartifactId=" + artifact + "\nversion=1.0\n")}
}

func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// readJar reads an archive with an empty temporary directory, which must be empty again afterwards.
func readJar(t *testing.T, data []byte) ([]inventory.Package, []inventory.UnreadFile) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	path := filepath.Join(t.TempDir(), "app.jar")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	takeUnread("")
	pkgs, err := parseJavaArchiveFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left in the temporary directory: %v", left)
	}
	files, _ := takeUnread("")
	return pkgs, files
}

func setLimit[T any](t *testing.T, limit *T, value T) {
	old := *limit
	*limit = value
	t.Cleanup(func() { *limit = old })
}

// An application packed into one JAR has its libraries' metadata anywhere among the classes.
func TestJarMetadataBehindManyClassesIsRead(t *testing.T) {
	var entries []entry
	for i := range maxEntriesRead + 5000 {
		entries = append(entries, entry{fmt.Sprintf("a/C%d.class", i), nil})
	}
	pkgs, unread := readJar(t, zipOf(t, append(entries, pomProperties("last"))...))
	if len(pkgs) != 1 || pkgs[0].Name != "g:last" || len(unread) != 0 {
		t.Errorf("packages = %v, unread = %v", pkgs, unread)
	}
}

// A library with native code for every platform is larger than what is read in memory.
func TestLargeNestedJarIsRead(t *testing.T) {
	inner := zipOf(t, entry{"native.so", make([]byte, 1<<20)}, pomProperties("native"))
	// Padding in front of a zip is allowed, and makes it large at no cost.
	large := append(make([]byte, maxNestedInMemory), inner...)
	pkgs, unread := readJar(t, zipOf(t, entry{"BOOT-INF/lib/native.jar", large}, entry{"BOOT-INF/lib/small.jar", zipOf(t, pomProperties("small"))}))
	if len(pkgs) != 2 || len(unread) != 0 {
		t.Errorf("packages = %v, unread = %v", pkgs, unread)
	}
}

// Anyone who can write a file under the scan path can make an archive to keep the collector busy
// or to fill the disk. It stops at the limits, says so, and keeps what it has read.
func TestHostileJarsStopAtTheLimits(t *testing.T) {
	check := func(t *testing.T, data []byte, wantPkgs int, want string) {
		t.Helper()
		pkgs, unread := readJar(t, data)
		if len(pkgs) != wantPkgs || len(unread) == 0 || !strings.Contains(unread[0].Reason, want) {
			t.Errorf("%d packages, unread = %v; want %d and %q", len(pkgs), unread, wantPkgs, want)
		}
	}
	t.Run("many metadata files", func(t *testing.T) {
		setLimit(t, &maxEntriesRead, 50)
		var entries []entry
		for i := range 200 {
			entries = append(entries, pomProperties(fmt.Sprint("a", i)))
		}
		check(t, zipOf(t, entries...), 50, "too many entries")
	})
	t.Run("many metadata files spread over nested archives", func(t *testing.T) {
		setLimit(t, &maxEntriesRead, 50)
		var entries []entry
		for i := range 200 {
			entries = append(entries, entry{fmt.Sprintf("lib/%d.jar", i), zipOf(t, pomProperties(fmt.Sprint("a", i)))})
		}
		// 200 archives are found, and each takes two: itself and its metadata.
		check(t, zipOf(t, entries...), 25, "too many entries")
	})
	t.Run("one nested archive that unpacks to more than allowed", func(t *testing.T) {
		setLimit(t, &maxNestedArchiveSize, 1<<20)
		check(t, zipOf(t, pomProperties("a"), entry{"lib/bomb.jar", make([]byte, 2<<20)}), 1, "too large")
	})
	t.Run("nested archives that do together", func(t *testing.T) {
		setLimit(t, &maxNestedTotal, 5<<19)
		inner := func(n string) []byte { return append(make([]byte, 1<<20), zipOf(t, pomProperties(n))...) }
		check(t, zipOf(t, entry{"1.jar", inner("a")}, entry{"2.jar", inner("b")}, entry{"3.jar", inner("c")}), 2, "too large")
	})
	t.Run("a nested archive larger than it says", func(t *testing.T) {
		data := zipOf(t, pomProperties("a"), entry{"lib/liar.jar", make([]byte, 100<<20)})
		// The size in the central directory, at 24 bytes into the entry's header there.
		at := bytes.LastIndex(data, []byte("lib/liar.jar")) - 46
		for _, claim := range []uint32{10, maxNestedInMemory + 10} {
			binary.LittleEndian.PutUint32(data[at+24:], claim)
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			budget := &archiveBudget{entries: 10, bytes: maxNestedTotal}
			if r, _, _, err := openNested(zr.File[1], budget); err == nil {
				r.Close()
				t.Errorf("claiming %d: no error", claim)
			}
			if used := maxNestedTotal - budget.bytes; used > int64(claim)+1 {
				t.Errorf("claiming %d: unpacked %d bytes", claim, used)
			}
			pkgs, unread := readJar(t, data)
			if len(pkgs) != 1 || len(unread) != 1 {
				t.Errorf("claiming %d: packages = %v, unread = %v", claim, pkgs, unread)
			}
		}
	})
}
