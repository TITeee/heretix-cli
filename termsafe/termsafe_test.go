package termsafe

import (
	"bytes"
	"fmt"
	"testing"
)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"libstdc++6 1.2~deb12u1":      "libstdc++6 1.2~deb12u1",
		"日本語 – café":                  "日本語 – café",
		"a\x1b[2Kb":                   `a\x1b[2Kb`,
		"a\nb\rc\td":                  `a\nb\rc\td`,
		"a\u009bb\x7f":                `a\x9bb\x7f`,
		"a\x9bb":                      `a\x9bb`, // the same control as a single byte, not UTF-8
		"abc\u202ecba\u200b\u2028end": `abc\u202ecba\u200b\u2028end`,
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriterKeepsLines(t *testing.T) {
	var b bytes.Buffer
	n, err := fmt.Fprintf(Writer(&b), "one\n\t%s\n", "x\x1b]0;t\a")
	if want := "one\n\tx\\x1b]0;t\\x07\n"; b.String() != want || err != nil || n != len("one\n\tx\x1b]0;t\a\n") {
		t.Errorf("got %q, %d, %v", b.String(), n, err)
	}
}
