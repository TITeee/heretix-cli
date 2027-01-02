package inventory

import "testing"

func TestSetNewestBase(t *testing.T) {
	npmTar := "/usr/local/lib/node_modules/npm/node_modules/tar/package.json"
	inv := &Inventory{Packages: Deduplicate([]Package{
		{Name: "openssl", Version: "3.0.1", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "same", Version: "1", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "added-by-dockerfile", Version: "1", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "two", Version: "1", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "dev", Version: "1", Ecosystem: "Debian:12", Source: "dpkg", Scope: "excluded"},
		{Name: "tar", Version: "7.4.3", Ecosystem: "npm", Source: "node_modules", Location: npmTar},
		// The application has this one too: a rebuild does not touch that copy.
		{Name: "glob", Version: "10.0.0", Ecosystem: "npm", Source: "node_modules", Location: "/usr/local/lib/node_modules/npm/node_modules/glob/package.json"},
		{Name: "glob", Version: "10.0.0", Ecosystem: "npm", Source: "node_modules", Location: "/app/node_modules/glob/package.json"},
		{Name: "pip", Version: "26.2.1", Ecosystem: "PyPI", Source: "dist-info", Location: "/usr/local/lib/python3.13/site-packages/pip-26.2.1.dist-info/METADATA"},
		{Name: "nowhere", Version: "1", Ecosystem: "npm", Source: "node_modules"},
	})}
	inv.SetNewestBase(NewestBase{Name: "node:22-slim"}, []Package{
		{Name: "openssl", Version: "3.0.9", SourceVersion: "3.0.9-src", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "same", Version: "1", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "two", Version: "2", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "two", Version: "3", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "dev", Version: "2", Ecosystem: "Debian:12", Source: "dpkg"},
		{Name: "tar", Version: "7.5.1", Ecosystem: "npm", Source: "node_modules", Location: npmTar},
		{Name: "glob", Version: "10.5.0", Ecosystem: "npm", Source: "node_modules", Location: "/usr/local/lib/node_modules/npm/node_modules/glob/package.json"},
		{Name: "pip", Version: "26.2.2", Ecosystem: "PyPI", Source: "dist-info", Location: "/usr/local/lib/python3.13/site-packages/pip-26.2.2.dist-info/METADATA"},
		{Name: "nowhere", Version: "2", Ecosystem: "npm", Source: "node_modules"},
	})
	want := map[string]string{"openssl": "3.0.9", "tar": "7.5.1", "pip": "26.2.2"}
	for _, p := range inv.Packages {
		got := ""
		if p.InNewestBase != nil {
			got = p.InNewestBase.Version
		}
		if got != want[p.Name] {
			t.Errorf("%s in the newest base = %q, want %q", p.Name, got, want[p.Name])
		}
	}
	if inv.Packages[0].InNewestBase.SourceVersion != "3.0.9-src" {
		t.Errorf("source version = %q", inv.Packages[0].InNewestBase.SourceVersion)
	}
	if inv.NewestBase.Ecosystem != "Debian:12" {
		t.Errorf("ecosystem = %q", inv.NewestBase.Ecosystem)
	}
}

// TestSetNewestBase_AnotherRelease: the same version in another release has other advisories.
func TestSetNewestBase_AnotherRelease(t *testing.T) {
	inv := &Inventory{Packages: []Package{{Name: "zlib", Version: "1.3", Ecosystem: "Alpine:v3.24", Source: "apk-db"}}}
	inv.SetNewestBase(NewestBase{Name: "node:22-alpine"}, []Package{{Name: "zlib", Version: "1.3", Ecosystem: "Alpine:v3.25", Source: "apk-db"}})
	if inv.Packages[0].InNewestBase == nil || inv.NewestBase.Ecosystem != "Alpine:v3.25" {
		t.Errorf("package = %+v, base = %+v", inv.Packages[0], inv.NewestBase)
	}
}

// TestPlacesSurviveAMergeWithAnOSManagedCopy: that copy is not checked, so where it is says nothing.
func TestPlacesSurviveAMergeWithAnOSManagedCopy(t *testing.T) {
	got := Deduplicate([]Package{
		{Name: "urllib3", Version: "1", Ecosystem: "PyPI", Category: CategoryOSManaged, Scope: "excluded", Location: "/usr/lib/python3/x"},
		{Name: "urllib3", Version: "1", Ecosystem: "PyPI", Location: "/usr/local/lib/x"},
	})[0]
	for _, place := range got.copies() {
		if place == "/usr/lib/python3/x" {
			t.Errorf("places = %q", got.copies())
		}
	}
}
