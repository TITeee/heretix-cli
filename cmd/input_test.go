package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/TITeee/heretix-cli/checker"
)

func TestResolveScanPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "v1")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := resolveScanPath(dir); err != nil || got != dir {
		t.Errorf("an (empty) directory: got %q, %v; want it as given", got, err)
	}
	for _, bad := range []string{filepath.Join(base, "missing"), file, ""} {
		if got, err := resolveScanPath(bad); err == nil {
			t.Errorf("resolveScanPath(%q) = %q, want an error", bad, got)
		}
	}

	t.Run("links", func(t *testing.T) {
		link, broken := filepath.Join(base, "current"), filepath.Join(base, "broken")
		if err := os.Symlink("v1", link); err != nil {
			t.Skip("no symbolic links here:", err)
		}
		if err := os.Symlink("gone", broken); err != nil {
			t.Fatal(err)
		}
		for _, given := range []string{link, link + string(filepath.Separator)} {
			if got, err := resolveScanPath(given); err != nil || got != dir {
				t.Errorf("resolveScanPath(%q) = %q, %v; want %q", given, got, err, dir)
			}
		}
		if _, err := resolveScanPath(broken); err == nil {
			t.Error("a broken link should be an error")
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("file modes do not stop this user")
		}
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o755)
		if _, err := resolveScanPath(dir); !errors.Is(err, os.ErrPermission) {
			t.Errorf("err = %v, want permission denied", err)
		}
	})
}

// The commands themselves stop, before they collect anything or call heretix-api.
func TestCommandsRefuseBadInput(t *testing.T) {
	t.Setenv("HERETIX_API_KEY", "x")
	missing := filepath.Join(t.TempDir(), "missing")
	commands := map[string]struct {
		cmd  *cobra.Command
		args []string
	}{"collect": {collectCmd, nil}, "scan": {scanCmd, nil}, "detect": {detectCmd, nil}}
	for name, c := range commands {
		cases := []struct {
			why, want string
			flags     map[string]string
		}{
			{"missing scan path", "missing", map[string]string{"scan-path": missing}},
			{"Dockerfile without an image", "--image", map[string]string{"dockerfile": "Dockerfile"}},
			{"unreadable Dockerfile", "--dockerfile", map[string]string{"image": "x", "dockerfile": missing}},
		}
		if name != "collect" { // which has a check of its own, for cyclonedx
			cases = append(cases, struct {
				why, want string
				flags     map[string]string
			}{"unknown format", "--format", map[string]string{"format": "jsn"}})
		}
		for _, tc := range cases {
			for f, v := range tc.flags {
				if err := c.cmd.Flags().Set(f, v); err != nil {
					t.Fatal(err)
				}
			}
			err := c.cmd.RunE(c.cmd, c.args)
			for f := range tc.flags {
				flag := c.cmd.Flags().Lookup(f)
				_ = flag.Value.Set(flag.DefValue)
				flag.Changed = false
			}
			c.cmd.SilenceUsage, c.cmd.SilenceErrors = false, false
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: err = %v, want one with %q", name, tc.why, err, tc.want)
			}
		}
	}
}

func TestDetectExitCode(t *testing.T) {
	failed := errors.Join(errors.New("glassworm: x"), errors.New("dep-confusion: y"))
	for _, tc := range []struct {
		findings bool
		failed   error
		want     int
	}{{false, nil, 0}, {true, nil, 1}, {false, failed, 2}, {true, failed, 2}} {
		if got := detectExitCode(tc.findings, tc.failed); got != tc.want {
			t.Errorf("detectExitCode(%v, %v) = %d, want %d", tc.findings, tc.failed, got, tc.want)
		}
	}
	if w := localChecksWarning(failed); !strings.Contains(w, "glassworm: x; dep-confusion: y") {
		t.Errorf("warning %q should name both checks on one line", w)
	}
}

func TestTimeoutDefaultsAgree(t *testing.T) {
	for name, c := range map[string]*cobra.Command{"check": checkCmd, "scan": scanCmd} {
		got, err := time.ParseDuration(c.Flags().Lookup("timeout").DefValue)
		if err != nil || got != checker.DefaultTimeout {
			t.Errorf("%s --timeout default = %v, %v; want %v", name, got, err, checker.DefaultTimeout)
		}
	}
}
