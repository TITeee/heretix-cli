package cmd

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestWarnPlainHTTP(t *testing.T) {
	for url, want := range map[string]bool{
		"http://api.example.com:5000": true,
		"HTTP://10.0.0.5":             true,
		"https://api.example.com":     false,
		"http://localhost:5000":       false,
		"http://127.0.0.1:5000":       false,
		"http://[::1]:5000":           false,
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = w
		warnPlainHTTP(url, "API key")
		os.Stderr = stderr
		w.Close()
		out, _ := io.ReadAll(r)
		if got := strings.Contains(string(out), "sending the API key over plain HTTP"); got != want {
			t.Errorf("%s: warned = %v, want %v", url, got, want)
		}
	}
}
