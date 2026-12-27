// Package termsafe keeps text that others chose (file names, package names, advisory
// summaries) from acting on the terminal it is shown on. JSON output needs none of it:
// the encoder escapes control characters.
package termsafe

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text returns s as one line, with control characters, invisible formatting characters and
// bytes that are not UTF-8 written out ("\x1b").
func Text(s string) string { return escape(s, "") }

// Writer passes text on to w with the same characters written out, but for line breaks and
// tabs. Each Write must hold whole characters, as fmt and log do.
func Writer(w io.Writer) io.Writer { return writer{w} }

type writer struct{ w io.Writer }

func (t writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(t.w, escape(string(p), "\n\t")); err != nil {
		return 0, err
	}
	return len(p), nil
}

func escape(s, keep string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case strings.ContainsRune(keep, r):
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x100 && unicode.IsControl(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}
