package collector

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"strings"
	"sync"

	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/safefile"
	"github.com/TITeee/heretix-cli/termsafe"
)

// maxUnreadShown is how many unread files the warning names, and maxUnreadReason how much of each
// reason: both come from files anyone may have put there.
const (
	maxUnreadShown  = 10
	maxUnreadReason = 200
)

// unread is what the collectors of the CollectAll under way could not read.
var unread struct {
	sync.Mutex
	files       []inventory.UnreadFile
	unsupported []string
}

// noteUnread records a file that is there but cannot be read, a truncated lock file for one, so
// that what it lists is missing. source is the collector's name.
//
// Left out are files that are not there (a link that leads nowhere lists nothing) and those
// safefile refused or was denied, which it counts in a warning of its own.
func noteUnread(verbose bool, source, path string, err error) {
	if verbose {
		log.Printf("[%s] error reading %s: %v", source, path, err)
	}
	if errors.Is(err, fs.ErrNotExist) || safefile.Told(err) {
		return
	}
	unread.Lock()
	defer unread.Unlock()
	unread.files = append(unread.files, inventory.UnreadFile{Source: source, Path: path, Reason: err.Error()})
}

// noteUnsupported records a lock file of a format heretix-cli does not read.
func noteUnsupported(path string) {
	unread.Lock()
	defer unread.Unlock()
	unread.unsupported = append(unread.unsupported, path)
}

// takeUnread returns what was recorded since it was last called. root, when given, is left off the
// paths: the directory an image was extracted to means nothing to the user.
func takeUnread(root string) (files []inventory.UnreadFile, unsupported []string) {
	unread.Lock()
	defer unread.Unlock()
	files, unsupported = unread.files, unread.unsupported
	unread.files, unread.unsupported = nil, nil
	if root != "" {
		for i := range files {
			files[i].Path = strings.TrimPrefix(files[i].Path, root)
			files[i].Reason = strings.ReplaceAll(files[i].Reason, root, "")
		}
		for i := range unsupported {
			unsupported[i] = strings.TrimPrefix(unsupported[i], root)
		}
	}
	return files, unsupported
}

// unreadWarning names the files that could not be read, or is "" for none.
func unreadWarning(files []inventory.UnreadFile) string {
	if len(files) == 0 {
		return ""
	}
	lines := make([]string, len(files))
	for i, f := range files {
		reason := termsafe.Text(f.Reason)
		if r := []rune(reason); len(r) > maxUnreadReason {
			reason = string(r[:maxUnreadReason]) + "..."
		}
		lines[i] = termsafe.Text(f.Path) + ": " + reason
	}
	return fmt.Sprintf("Warning: %s could not be read, so what is in %s is missing:%s",
		inventory.CountUnread(files), itOrThem(len(files)), shortList(lines))
}

// unsupportedWarning names the lock files of an unsupported format, or is "" for none.
func unsupportedWarning(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	lines := make([]string, len(paths))
	for i, p := range paths {
		lines[i] = termsafe.Text(p)
	}
	return fmt.Sprintf("Warning: Bun's lock file is not supported, so the packages of %d project(s) are missing. "+
		"After \"bun install\" they are read from node_modules:%s", len(paths), shortList(lines))
}

func itOrThem(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// shortList is the lines, each on its own, up to maxUnreadShown.
func shortList(lines []string) string {
	more := ""
	if n := len(lines) - maxUnreadShown; n > 0 {
		lines, more = lines[:maxUnreadShown], fmt.Sprintf("\n  and %d more (--verbose names them all)", n)
	}
	return "\n  " + strings.Join(lines, "\n  ") + more
}

// unmarshalXML is xml.Unmarshal that also takes the single-byte encodings older projects declare
// (encoding="ISO-8859-1"), which the standard library refuses. What is read from these files,
// coordinates and versions, is ASCII, the same in all of them.
func unmarshalXML(data []byte, v any) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "iso-8859-1", "latin1", "us-ascii", "ascii", "iso-8859-15", "windows-1252", "cp1252":
			return &latin1Reader{in: in}, nil
		}
		return nil, fmt.Errorf("encoding %q is not supported", charset)
	}
	return d.Decode(v)
}

// latin1Reader turns ISO-8859-1 into UTF-8.
type latin1Reader struct {
	in   io.Reader
	left []byte
}

func (r *latin1Reader) Read(p []byte) (int, error) {
	if len(r.left) == 0 {
		buf := make([]byte, 4096)
		n, err := r.in.Read(buf)
		if n == 0 {
			return 0, err
		}
		for _, b := range buf[:n] {
			r.left = append(r.left, string(rune(b))...)
		}
	}
	n := copy(p, r.left)
	r.left = r.left[n:]
	return n, nil
}
