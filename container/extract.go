package container

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// limits bound what an image can make the host write.
type limits struct {
	file  int64 // a larger file is left out: a cut one would be read as if it were whole
	total int64 // more than this in all stops the extraction
}

var defaultLimits = limits{file: 500 << 20, total: 64 << 30}

// extract writes the entries of a tar stream under destDir, and says which it left
// out and why. An image is not trusted: its entries can name paths outside destDir,
// or go there through a link an earlier entry made.
//
// Everything is written through os.Root, which refuses a path that leaves destDir
// however it does. What stays there is safe to read with ordinary file functions
// as well: an absolute link target is made relative to destDir, which is what it
// means inside the image, and a link that still leads outside is removed.
func extract(r io.Reader, destDir string, max limits) (left []string, err error) {
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	skip := func(name string, why any) { left = append(left, fmt.Sprintf("%s (%v)", name, why)) }
	var links []string
	var total int64
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return left, fmt.Errorf("read tar: %w", err)
		}
		name, ok := entryName(hdr.Name)
		if !ok {
			skip(hdr.Name, "outside the image")
			continue
		}
		if name == "." {
			continue
		}
		// An entry without content takes space too.
		total += 512
		if hdr.Typeflag == tar.TypeReg {
			total += hdr.Size
		}
		if total > max.total {
			return left, fmt.Errorf("the image holds more than %d GiB of files", max.total>>30)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				skip(name, err)
			}

		case tar.TypeReg:
			if hdr.Size > max.file {
				skip(name, fmt.Sprintf("larger than %d MiB", max.file>>20))
				continue
			}
			f, err := createFile(root, name, hdr.FileInfo().Mode())
			if err != nil {
				skip(name, err)
				continue
			}
			_, err = io.Copy(f, tr)
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				return left, fmt.Errorf("write %s: %w", name, err)
			}

		case tar.TypeSymlink:
			if err := makeWay(root, name); err != nil {
				skip(name, err)
				continue
			}
			if err := root.Symlink(filepath.FromSlash(linkTarget(name, hdr.Linkname)), name); err != nil {
				skip(name, err)
				continue
			}
			links = append(links, name)

		case tar.TypeLink:
			target, ok := entryName(hdr.Linkname)
			if !ok {
				skip(name, "a link to outside the image")
				continue
			}
			if err := makeWay(root, name); err != nil {
				skip(name, err)
				continue
			}
			if err := root.Link(target, name); err != nil {
				skip(name, err)
				continue
			}
			// A hard link to a symbolic link is that link again, read from another directory.
			links = append(links, name)
		}
	}

	// Only now are the links complete: one can go outside through another made later.
	for _, name := range links {
		info, err := root.Lstat(name)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		_, err = root.Stat(name)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := root.Remove(name); err != nil {
			return left, fmt.Errorf("remove the link %s, which leads outside the image: %w", name, err)
		}
		// A link that only leads back to itself has no content to miss. Two names that
		// differ in case become one on macOS and Windows, which makes such links.
		if !errors.Is(err, syscall.ELOOP) {
			skip(name, "a link that leads outside the image")
		}
	}
	return left, nil
}

// entryName is a tar entry's name as a path below the root, "." for the root
// itself. ok is false for a name that starts above it. On Windows the names come
// with backslashes (mutate.Extract cleans them for the host), and a backslash in the
// image's own name would separate directories there as well.
func entryName(name string) (cleaned string, ok bool) {
	cleaned = path.Clean(strings.TrimLeft(filepath.ToSlash(name), "/"))
	return cleaned, cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}

// linkTarget is where a link in the image points, as a target that means the same
// below destDir: one that is absolute, or climbs above the root, is written
// relative to the link's own directory.
func linkTarget(name, target string) string {
	dir := path.Dir(name)
	target = filepath.ToSlash(target)
	if !path.IsAbs(target) {
		if _, ok := entryName(path.Join(dir, target)); ok {
			return target
		}
		target = path.Join("/", dir, target)
	}
	up := ""
	if dir != "." {
		up = strings.Repeat("../", strings.Count(dir, "/")+1)
	}
	return path.Clean(up + strings.TrimPrefix(path.Clean(target), "/"))
}

// createFile makes a new file: writing into one that is there could go through a
// link, or change another name of the same file. The owner can always read it, and
// a setuid bit is not kept.
func createFile(root *os.Root, name string, mode fs.FileMode) (*os.File, error) {
	if err := makeWay(root, name); err != nil {
		return nil, err
	}
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode.Perm()|0o600)
}

// makeWay makes the directory of an entry, and removes what an earlier entry left
// at its name.
func makeWay(root *os.Root, name string) error {
	if dir := path.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
