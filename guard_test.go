package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests in this file read the sources for calls that need care each time they are used, and
// fail on one in a place that is not listed. A new place is added to its list with the reason.

// Files that start other programs. What a scanned directory holds must not choose the program,
// nor an argument that it could take for an option.
var startsPrograms = map[string]string{
	"collector/bundler.go":                  "ruby reads a Gemfile, with --build-tools only",
	"collector/collect.go":                  "cmd /c ver, fixed arguments",
	"collector/dpkg.go":                     "dpkg-query, fixed arguments",
	"collector/golang.go":                   "go list and go mod graph; in a scanned directory with --build-tools only",
	"collector/maven.go":                    "mvn dependency:tree, with --build-tools only",
	"collector/npm.go":                      "npm and pnpm list the global packages, fixed arguments",
	"collector/pypi.go":                     "pip list, fixed arguments",
	"collector/windows_registry_windows.go": "powershell, a fixed script",
	"cmd/remediate.go":                      "only looks for the package manager",
	"remediate/runner.go":                   "runs what the remediate command planned, without the access token in its environment",
}

// Clients that follow redirects, or have them refused somewhere else.
var clientsWithoutCheckRedirect = map[string]string{
	"cmd/schedule.go":              "management.Client refuses redirects on each request (TestManagementRefusesRedirects)",
	"cmd/upload.go":                "management.Client refuses redirects on each request (TestManagementRefusesRedirects)",
	"cmd/remediate.go":             "management.Client refuses redirects on each request (TestManagementRefusesRedirects)",
	"collector/gen_maven_names.go": "go generate only: downloads a public file, and sends no secret",
	"detector/depconfusion.go":     "asks the public npm registry, and sends no secret",
}

// Files that write to the terminal's error output as it is. The others write through
// termsafe.Writer, which keeps control characters in what others chose from acting on it.
var writesToStderr = map[string]string{
	"cmd/root.go":          "makes cmd's stderr, a termsafe.Writer",
	"container/image.go":   "makes container's stderr, a termsafe.Writer",
	"collector/collect.go": "the default of Progress, which cmd replaces with its stderr",
	"detector/detector.go": "draws the checks' progress with control codes of its own",
	"cmd/remediate.go":     "a terminal for the updates' progress (remediate_progress.go): control codes of its own, the names through termsafe.Text",
}

type source struct {
	path string // with forward slashes, from the repository's root
	file *ast.File
}

func sources(t *testing.T) []source {
	t.Helper()
	var out []source
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || (path != "." && strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		out = append(out, source{filepath.ToSlash(path), f})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 50 {
		t.Fatalf("only %d sources found", len(out))
	}
	return out
}

// importName is what f calls the package at path, or "" when it does not import it.
func importName(f *ast.File, path string) string {
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return path[strings.LastIndex(path, "/")+1:]
	}
	return ""
}

// uses lists the names f takes from the package at path.
func uses(f *ast.File, path string) []string {
	name := importName(f, path)
	if name == "" {
		return nil
	}
	if name == "." || name == "_" {
		return []string{name}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		if isSelector(n, name, "") {
			out = append(out, n.(*ast.SelectorExpr).Sel.Name)
		}
		return true
	})
	return out
}

// isSelector reports whether n is pkg.name (any name when it is "").
func isSelector(n ast.Node, pkg, name string) bool {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == pkg && (name == "" || sel.Sel.Name == name)
}

func TestProgramsAreStartedOnlyInListedFiles(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range sources(t) {
		if importName(s.file, "os/exec") != "" {
			seen[s.path] = true
			if startsPrograms[s.path] == "" {
				t.Errorf("%s imports os/exec and is not in startsPrograms", s.path)
			}
		}
		for path, names := range map[string][]string{"os": {"StartProcess"}, "syscall": {"Exec", "ForkExec", "StartProcess", "CreateProcess"}} {
			for _, used := range uses(s.file, path) {
				if slices.Contains(names, used) {
					t.Errorf("%s: %s.%s: use os/exec", s.path, path, used)
				}
			}
		}
	}
	for path := range startsPrograms {
		if !seen[path] {
			t.Errorf("startsPrograms lists %s, which does not import os/exec", path)
		}
	}
}

// Go's client follows redirects unless told not to, and sends an API key in a header of its own,
// or a secret in the body, along to wherever the redirect points.
func TestHTTPClientsRefuseRedirects(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range sources(t) {
		for _, used := range uses(s.file, "net/http") {
			if slices.Contains([]string{".", "Get", "Head", "Post", "PostForm", "DefaultClient"}, used) {
				t.Errorf("%s: http.%s follows redirects: use a client with CheckRedirect", s.path, used)
			}
		}
		for path, names := range map[string][]string{"net": {"Dial", "DialTimeout", "DialTCP", "Dialer"}, "crypto/tls": {"Dial", "DialWithDialer", "Dialer"}} {
			for _, used := range uses(s.file, path) {
				if slices.Contains(names, used) {
					t.Errorf("%s: %s.%s: use an http.Client with CheckRedirect", s.path, path, used)
				}
			}
		}
		name := importName(s.file, "net/http")
		ast.Inspect(s.file, func(n ast.Node) bool {
			made, refuses := false, false
			switch n := n.(type) {
			case *ast.CompositeLit:
				made = isSelector(n.Type, name, "Client")
				for _, e := range n.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						key, _ := kv.Key.(*ast.Ident)
						refuses = refuses || key != nil && key.Name == "CheckRedirect"
					}
				}
			case *ast.ValueSpec: // var c http.Client
				made = n.Type != nil && isSelector(n.Type, name, "Client")
			case *ast.CallExpr: // new(http.Client)
				fun, _ := n.Fun.(*ast.Ident)
				made = fun != nil && fun.Name == "new" && len(n.Args) == 1 && isSelector(n.Args[0], name, "Client")
			}
			if made && !refuses {
				seen[s.path] = true
				if clientsWithoutCheckRedirect[s.path] == "" {
					t.Errorf("%s: an http.Client without CheckRedirect, not in clientsWithoutCheckRedirect", s.path)
				}
			}
			return true
		})
	}
	for path := range clientsWithoutCheckRedirect {
		if !seen[path] {
			t.Errorf("clientsWithoutCheckRedirect lists %s, which makes no such client", path)
		}
	}
}

// Every request management.Client sends is sent by a client that refuses redirects.
func TestManagementRefusesRedirects(t *testing.T) {
	sent := 0
	for _, s := range sources(t) {
		if !strings.HasPrefix(s.path, "management/") {
			continue
		}
		for _, d := range s.file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			sends, refuses := false, false
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					sel, ok := n.Fun.(*ast.SelectorExpr)
					sends = sends || ok && slices.Contains([]string{"Do", "Get", "Head", "Post", "PostForm"}, sel.Sel.Name) && !isSelector(sel.X, "resp", "Header")
				case *ast.AssignStmt:
					for _, l := range n.Lhs {
						sel, ok := l.(*ast.SelectorExpr)
						refuses = refuses || ok && sel.Sel.Name == "CheckRedirect"
					}
				}
				return true
			})
			if sends {
				sent++
				if !refuses {
					t.Errorf("%s: %s sends a request without setting CheckRedirect", s.path, fn.Name.Name)
				}
			}
		}
	}
	if sent == 0 {
		t.Error("no function that sends a request was found")
	}
}

func TestStderrIsWrittenThroughTermsafe(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range sources(t) {
		if strings.HasPrefix(s.path, "contrib/") { // tools of their own
			continue
		}
		n := 0
		for _, used := range uses(s.file, "os") {
			if used == "Stderr" {
				n++
			}
		}
		if n == 0 {
			continue
		}
		seen[s.path] = true
		if writesToStderr[s.path] == "" {
			t.Errorf("%s uses os.Stderr and is not in writesToStderr", s.path)
		} else if strings.HasSuffix(writesToStderr[s.path], "a termsafe.Writer") && n > 1 {
			t.Errorf("%s uses os.Stderr %d times: only to make its stderr", s.path, n)
		}
	}
	for path := range writesToStderr {
		if !seen[path] {
			t.Errorf("writesToStderr lists %s, which does not use os.Stderr", path)
		}
	}
}
