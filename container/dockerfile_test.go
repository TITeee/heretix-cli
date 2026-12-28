package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBaseImage(t *testing.T) {
	tests := map[string]struct{ dockerfile, want, wantErr string }{
		"simple":                   {"FROM alpine:3.19\nRUN echo hi\n", "alpine:3.19", ""},
		"stage name":               {"FROM golang:1.25 AS builder\nCOPY . .\n", "golang:1.25", ""},
		"scratch":                  {"FROM scratch\n", "", ""},
		"lowercase":                {"from ubuntu:22.04\n", "ubuntu:22.04", ""},
		"platform flag":            {"FROM --platform=linux/amd64 alpine:3.20\n", "alpine:3.20", ""},
		"platform flag, variable":  {"FROM --platform=$BUILDPLATFORM alpine:3.20 AS b\n", "alpine:3.20", ""},
		"tab":                      {"FROM\talpine:3.20\n", "alpine:3.20", ""},
		"CRLF and BOM":             {"\ufeffFROM alpine:3.20\r\nRUN x\r\n", "alpine:3.20", ""},
		"continued line":           {"FROM \\\n  # why\n  alpine:3.20\n", "alpine:3.20", ""},
		"other escape character":   {"# escape=`\nFROM `\n  windows:ltsc2025\nCOPY a C:\\\n", "windows:ltsc2025", ""},
		"final stage":              {"FROM golang:1.26 AS build\nFROM alpine:3.20\n", "alpine:3.20", ""},
		"final stage on a stage":   {"FROM node:24 AS deps\nFROM Deps AS build\nFROM golang:1.26\nFROM build\n", "node:24", ""},
		"final stage on scratch":   {"FROM golang:1.26 AS build\nFROM scratch\n", "", ""},
		"stage named as its image": {"FROM alpine AS alpine\n", "alpine", ""},
		"ARG":                      {"ARG V=3.20\nFROM alpine:${V}\n", "alpine:3.20", ""},
		"ARG without braces":       {"ARG R=ghcr.io V=\"1.2\"\nFROM $R/app:$V-slim\n", "ghcr.io/app:1.2-slim", ""},
		"ARG from an ARG":          {"ARG V=3\nARG IMG=alpine:$V\nFROM ${IMG}\n", "alpine:3", ""},
		"ARG names the stage":      {"ARG S=b\nFROM alpine AS a\nFROM debian AS b\nFROM $S\n", "debian", ""},
		"default in the reference": {"ARG V\nFROM alpine:${V:-3.20}\n", "alpine:3.20", ""},
		"value in the reference":   {"ARG V=1\nFROM alpine:3${V:+.20}\n", "alpine:3.20", ""},
		"ARG of a stage":           {"ARG V=1\nFROM a AS x\nARG V=2\nFROM alpine:$V\n", "alpine:1", ""},
		"heredoc":                  {"FROM alpine\nRUN <<EOF sql\nSELECT 1\nFROM users\nEOF\n", "alpine", ""},
		"heredoc, tabs and quotes": {"FROM alpine\nRUN cat <<-\"E1\" > /x\nFROM a\n\tE1\nUSER x\n", "alpine", ""},
		"not a heredoc":            {"FROM golang AS b\nRUN echo ' <<EOF'\nFROM alpine\n", "alpine", ""},
		"unused stage's variable":  {"FROM x:$NOPE AS b\nFROM alpine\n", "alpine", ""},

		"no FROM":               {"RUN echo hi\n", "", "no FROM"},
		"FROM without an image": {"FROM --platform=linux/amd64\n", "", "names no image"},
		"ARG without a default": {"ARG V\nFROM alpine:$V\n", "", "variable V has no default"},
		"platform variable":     {"FROM base-${TARGETARCH}\n", "", "variable TARGETARCH has no default"},
		"unsupported modifier":  {"ARG V=1\nFROM alpine:${V%.*}\n", "", "not supported"},
		"unclosed":              {"FROM alpine:${V\n", "", "not closed"},
		"empty name":            {"ARG V=\nFROM $V\n", "", "empty"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "Dockerfile")
			if err := os.WriteFile(path, []byte(tc.dockerfile), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := BaseImage(path)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("BaseImage = %q, %v; want an error with %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("BaseImage = %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	if _, err := BaseImage(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("expected an error for a missing Dockerfile")
	}
}
