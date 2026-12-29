package collector

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

func TestRPMFromOutside(t *testing.T) {
	tests := []struct {
		osID, vendor string
		want         bool
	}{
		{"almalinux", "AlmaLinux", false},
		{"almalinux", "CloudLinux", false}, // in AlmaLinux 8's own image
		{"rocky", "Rocky Enterprise Software Foundation", false},
		{"rhel", "Red Hat, Inc.", false},
		{"ol", "Oracle America", false},
		{"centos", "CentOS", false},
		{"rocky", "CentOS", false}, // left over on a converted host
		{"almalinux", "Docker", true},
		{"rhel", "Fedora Project", true}, // EPEL
		{"almalinux", "Not AlmaLinux", true},
		{"almalinux", "", false},
		{"almalinux", "(none)", false},
		{"fedora", "Fedora Project", false},
		{"", "Docker", false},
	}
	for _, tt := range tests {
		if got := rpmFromOutside(tt.osID, tt.vendor); got != tt.want {
			t.Errorf("rpmFromOutside(%q, %q) = %v, want %v", tt.osID, tt.vendor, got, tt.want)
		}
	}
}

func TestDpkgFromOutside(t *testing.T) {
	tests := []struct {
		osID, maintainer string
		want             bool
	}{
		{"debian", "Docker <support@docker.com>", true},
		{"ubuntu", "Docker <support@docker.com>", true},
		{"debian", "Debian Go Team <team+pkg-go@tracker.debian.org>", false},
		{"debian", "Someone <someone@debian.org>", false},
		{"ubuntu", "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", false},
		{"ubuntu", "Someone <SOMEONE@Canonical.COM>", false},
		// Looks like the distributor's, but is not its domain.
		{"debian", "debian.org <a@notdebian.org>", true},
		{"debian", "Someone@debian.org <a@debian.org.example.com>", true},
		// Says nothing usable: as before, the distributor's.
		{"debian", "", false},
		{"debian", "Docker", false},
		{"debian", "Docker <support>", false},
		{"debian", "Docker <support@>", false},
		{"debian", "Docker <support@docker.com", false},
		{"debian", "support@docker.com", false},
		{"linuxmint", "Someone <a@linuxmint.com>", false},
		{"", "Docker <support@docker.com>", false},
	}
	for _, tt := range tests {
		if got := dpkgFromOutside(tt.osID, tt.maintainer); got != tt.want {
			t.Errorf("dpkgFromOutside(%q, %q) = %v, want %v", tt.osID, tt.maintainer, got, tt.want)
		}
	}
}

func TestMarkOSManaged_LeavesPackagesFromOutsideTheDistributor(t *testing.T) {
	root := t.TempDir()
	record := func(name, maintainer string) string {
		return "Package: " + name + "\nStatus: install ok installed\n" + maintainer + "Version: 1.0\n\n"
	}
	writeTree(t, root, map[string]string{
		"etc/os-release": "ID=debian\nVERSION_ID=\"13\"\n",
		"var/lib/dpkg/status": record("docker-ce-cli", "Maintainer: Docker <support@docker.com>\n") +
			record("delve", "Maintainer: Debian Go Team <team+pkg-go@tracker.debian.org>\n") +
			record("claims-debian", "Maintainer: Debian <x@debian.org>\n") +
			record("no-maintainer", "") +
			record("python3-personal", "Maintainer: Someone <me@example.com>\n") +
			record("two-archs", "Maintainer: Other <a@example.com>\n") +
			record("two-archs", "Maintainer: Debian <x@debian.org>\n"),
		"var/lib/dpkg/info/docker-ce-cli.list":    "/usr/bin/docker\n",
		"var/lib/dpkg/info/delve.list":            "/usr/bin/dlv\n",
		"var/lib/dpkg/info/claims-debian.list":    "/usr/bin/claims\n",
		"var/lib/dpkg/info/no-maintainer.list":    "/usr/bin/nobody\n",
		"var/lib/dpkg/info/two-archs.list":        "/usr/bin/two\n",
		"var/lib/dpkg/info/not-in-status.list":    "/usr/bin/unknown\n",
		"var/lib/dpkg/info/python3-personal.list": "/usr/lib/python3/dist-packages/a-1.dist-info/METADATA\n/opt/personal/b.jar\n",
	})
	want := map[string]bool{ // path: OS-managed
		"/usr/bin/docker":  false,
		"/usr/bin/dlv":     true,
		"/usr/bin/claims":  true,
		"/usr/bin/nobody":  true,
		"/usr/bin/two":     true,
		"/usr/bin/unknown": true,
		"/usr/lib/python3/dist-packages/a-1.dist-info/METADATA": true,
		"/opt/personal/b.jar": false,
	}
	var pkgs []inventory.Package
	for p := range want {
		pkgs = append(pkgs, inventory.Package{Name: p, Version: "1", Source: "gobinary",
			Location: filepath.Join(root, filepath.FromSlash(p))})
	}
	markOSManaged(pkgs, root, false)
	for _, p := range pkgs {
		if got := p.Category == inventory.CategoryOSManaged; got != want[p.Name] {
			t.Errorf("%s: OS-managed = %v, want %v", p.Name, got, want[p.Name])
		}
		if (p.Scope == "excluded") != want[p.Name] {
			t.Errorf("%s: Scope = %q", p.Name, p.Scope)
		}
	}
}

// The sample database's packages, with their Vendor as it is and replaced by
// another of the same length.
func TestOSFileOwnership_ReadsTheRPMVendor(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "rpmdb-sample.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.ReplaceAll(fixture, []byte("\x00AlmaLinux\x00AlmaLinux\x00"), []byte("\x00Elsewhere\x00Elsewhere\x00"))
	if bytes.Equal(other, fixture) {
		t.Fatal("the sample database has no Vendor to replace")
	}
	for name, tt := range map[string]struct {
		db      []byte
		outside bool
	}{"distributor": {fixture, false}, "another publisher": {other, true}} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"etc/os-release":           "ID=\"almalinux\"\nVERSION_ID=\"9.6\"\n",
			"var/lib/rpm/rpmdb.sqlite": string(tt.db),
		})
		_, outside := osFileOwnership(root, false)
		if got := len(outside) > 0; got != tt.outside {
			t.Errorf("%s: outside = %v, want any = %v", name, outside, tt.outside)
		}
	}
}
