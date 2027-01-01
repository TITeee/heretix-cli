// Package safefile reads files found by walking a scanned filesystem. Whoever can
// write there chooses what a file name such as package-lock.json stands for, so
// only regular files are opened, without ever waiting for one, and what is read
// into memory whole is bounded.
//
// A file named by the user on the command line is not read through here: that can
// be a pipe on purpose.
package safefile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
)

// MaxSize is the largest file ReadFile reads. Lock files and manifests are far
// smaller, the largest a few tens of MiB.
const MaxSize = 128 << 20

// maxSize is MaxSize, lowered in tests.
var maxSize int64 = MaxSize

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("too large")
)

// Open is os.Open for a regular file, or a link to one. Anything else is refused.
// A file there is no permission to read is told in SkippedWarning like a refused one.
func Open(path string) (*os.File, error) {
	// Looked at before opening, since opening some devices already does something.
	info, err := os.Stat(path)
	if err != nil {
		noteDenied(path, err)
		return nil, err
	}
	if err := checkRegular(path, info); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		noteDenied(path, err)
		return nil, err
	}
	// And again on what was opened: the name can stand for something else by now.
	info, err = f.Stat()
	if err == nil {
		err = checkRegular(path, info)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ReadFile is os.ReadFile for a regular file of at most MaxSize.
func ReadFile(path string) ([]byte, error) {
	f, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if info.Size() <= maxSize {
		buf.Grow(int(info.Size()) + bytes.MinRead)
		// One byte past the limit tells a file that grew since from one that fits.
		if _, err := buf.ReadFrom(io.LimitReader(f, maxSize+1)); err != nil {
			return nil, &fs.PathError{Op: "read", Path: path, Err: err}
		}
	}
	if info.Size() > maxSize || int64(buf.Len()) > maxSize {
		note(path, fmt.Sprintf("larger than %d MiB", maxSize>>20))
		return nil, &fs.PathError{Op: "read", Path: path, Err: errTooLarge}
	}
	// Some Windows tools put a byte order mark first, which a JSON parser refuses.
	return bytes.TrimPrefix(buf.Bytes(), []byte("\xef\xbb\xbf")), nil
}

// Told reports whether err is one SkippedWarning tells about: a file that was refused (not a
// regular file, too large) or that there is no permission to read.
func Told(err error) bool {
	return errors.Is(err, errNotRegular) || errors.Is(err, errTooLarge) || errors.Is(err, fs.ErrPermission)
}

func checkRegular(path string, info fs.FileInfo) error {
	if info.Mode().IsRegular() {
		return nil
	}
	// A directory that has the name of a file is ordinary, and holds nothing to miss.
	if !info.IsDir() {
		note(path, "not a regular file")
	}
	return &fs.PathError{Op: "open", Path: path, Err: errNotRegular}
}

// skipped are the files refused or denied so far. Several collectors read the same file, and
// a run can scan more than once: each file is told once.
var skipped struct {
	sync.Mutex
	seen map[string]bool
	new  []skip
}

type skip struct{ path, why string }

func note(path, why string) {
	skipped.Lock()
	defer skipped.Unlock()
	if skipped.seen[path] {
		return
	}
	if skipped.seen == nil {
		skipped.seen = map[string]bool{}
	}
	skipped.seen[path] = true
	skipped.new = append(skipped.new, skip{path, why})
}

func noteDenied(path string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		note(path, "permission denied")
	}
}

// SkippedWarning says which files were refused since it was last asked, or "" for
// none. root, when given, is left off the path: the directory an image was
// extracted to means nothing to the user.
func SkippedWarning(root string) string {
	skipped.Lock()
	defer skipped.Unlock()
	if len(skipped.new) == 0 {
		return ""
	}
	first, n := skipped.new[0], len(skipped.new)
	skipped.new = nil
	noun := "files were"
	if n == 1 {
		noun = "file was"
	}
	// Quoted: the name can hold anything, control characters included.
	return fmt.Sprintf("Warning: %d %s not read, so what they list is missing. The first: %q (%s)", n, noun, strings.TrimPrefix(first.path, root), first.why)
}
