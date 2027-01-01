//go:build ignore

// Writes maven_names.txt: the Maven packages that security advisories name, as groupId:artifactId,
// from OSV's public export. Run it before a release (go generate ./collector) and look at the diff.
package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	export  = "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip"
	maxSize = 500 << 20
	// fewest is a check on the export: far fewer names than last time means it is not whole.
	fewest = 3000
)

// Names end up in SBOMs, so only what a Maven coordinate can hold is taken.
var valid = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)

func main() {
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Get(export)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("%s: %s", export, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize))
	if err != nil {
		log.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		log.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			log.Fatal(err)
		}
		var record struct {
			Withdrawn string `json:"withdrawn"`
			Affected  []struct {
				Package struct{ Ecosystem, Name string } `json:"package"`
			} `json:"affected"`
		}
		err = json.NewDecoder(rc).Decode(&record)
		rc.Close()
		if err != nil {
			log.Fatalf("%s: %v", f.Name, err)
		}
		if record.Withdrawn != "" {
			continue
		}
		for _, a := range record.Affected {
			if a.Package.Ecosystem != "Maven" {
				continue
			}
			if !valid.MatchString(a.Package.Name) {
				log.Printf("left out: %q", a.Package.Name)
				continue
			}
			names[a.Package.Name] = true
		}
	}
	if len(names) < fewest {
		log.Fatalf("only %d names, so the export is not whole", len(names))
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	slices.Sort(sorted)
	if err := os.WriteFile("maven_names.txt", []byte(strings.Join(sorted, "\n")+"\n"), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d names\n", len(sorted))
}
