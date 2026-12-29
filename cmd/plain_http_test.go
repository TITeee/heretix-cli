package cmd

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestWarnPlainHTTP(t *testing.T) {
	defer func(w io.Writer) { stderr = w }(stderr)
	for url, want := range map[string]bool{
		"http://api.example.com:5000": true,
		"HTTP://10.0.0.5":             true,
		"https://api.example.com":     false,
		"http://localhost:5000":       false,
		"http://127.0.0.1:5000":       false,
		"http://[::1]:5000":           false,
	} {
		var out bytes.Buffer
		stderr = &out
		warnPlainHTTP(url, "API key")
		if got := strings.Contains(out.String(), "sending the API key over plain HTTP"); got != want {
			t.Errorf("%s: warned = %v, want %v", url, got, want)
		}
	}
}
