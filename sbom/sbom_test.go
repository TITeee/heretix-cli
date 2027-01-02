package sbom

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/TITeee/heretix-cli/inventory"
)

// CycloneDX requires every bom-ref to be unique within a BOM, and this package
// follows the spec's recommendation of deriving bom-ref from the PURL. These
// tests guard that derivation: the first checks the invariant structurally, so
// a new collector cannot quietly break it, and the second checks the behaviour
// that keeps the BOM valid when it is broken anyway.

// sourceEcosystem records the ecosystem string each collector pairs with a
// given Package.Source. It is maintained by hand on purpose: the pairing is a
// contract between the collectors and PURL generation that nothing else
// enforces, and writing it down is what makes a violation testable.
//
// OS sources are absent because their ecosystem varies per distro and is
// carried in the PURL's distro qualifier; TestOSEcosystemsProduceDistinctPURLs
// covers those instead.
var sourceEcosystem = map[string]string{
	"requirements.txt":    "PyPI",
	"Pipfile.lock":        "PyPI",
	"poetry.lock":         "PyPI",
	"uv.lock":             "PyPI",
	"pdm.lock":            "PyPI",
	"pip":                 "PyPI",
	"dist-info":           "PyPI",
	"package-lock.json":   "npm",
	"npm-shrinkwrap.json": "npm",
	"yarn.lock":           "npm",
	"pnpm-lock.yaml":      "npm",
	"npm-global":          "npm",
	"pnpm-global":         "npm",
	"pnpm-virtual-store":  "npm",
	"node_modules":        "npm",
	"go.mod":              "Go",
	"gobinary":            "Go",
	"composer.lock":       "composer",
	"Cargo.lock":          "crates.io",
	"Gemfile.lock":        "RubyGems",
	"deps.json":           "NuGet",
	"packages.lock.json":  "NuGet",
	"wordpress":           "WordPress",
	"pom.xml":             "Maven",
	"build.gradle":        "Maven",
	"build.gradle.kts":    "Maven",
	"gradle.lockfile":     "Maven",
	"jar":                 "Maven",
}

// osSources have a per-distro ecosystem rather than a fixed one.
var osSources = map[string]bool{"rpm": true, "dpkg": true, "apk-db": true}

// TestSourcesSharingPURLTypeShareEcosystem is the structural guard.
//
// inventory.Deduplicate keys on name+version+ecosystem, while the PURL is built
// from name+version+source. Two entries differing only in ecosystem therefore
// survive deduplication but collapse to one PURL — which would put two
// components on the same bom-ref. The only way that happens is if two sources
// mapping to the same PURL type are tagged with different ecosystems, so that
// is what this asserts.
//
// This is not theoretical: the Gradle collector shipped tagging packages
// "Gradle" while Maven used "Maven", both resolving to pkg:maven/... PURLs.
func TestSourcesSharingPURLTypeShareEcosystem(t *testing.T) {
	byPURLType := map[string]map[string][]string{} // purlType → ecosystem → sources

	for source, purlType := range ecosystemToPURLType {
		if osSources[source] {
			continue
		}
		eco, ok := sourceEcosystem[source]
		if !ok {
			t.Errorf("source %q is in ecosystemToPURLType but not in this test's sourceEcosystem map; "+
				"add it so the PURL-uniqueness invariant stays checked", source)
			continue
		}
		if byPURLType[purlType] == nil {
			byPURLType[purlType] = map[string][]string{}
		}
		byPURLType[purlType][eco] = append(byPURLType[purlType][eco], source)
	}

	for purlType, byEco := range byPURLType {
		if len(byEco) > 1 {
			t.Errorf("PURL type %q is produced by sources with %d different ecosystems %v; "+
				"packages found by two of these would survive Deduplicate but share one PURL, "+
				"putting two components on the same bom-ref",
				purlType, len(byEco), byEco)
		}
	}
}

// TestOSEcosystemsProduceDistinctPURLs checks the OS side of the same
// invariant. There the ecosystem does reach the PURL, but only through
// ecosystemToDistroQualifier, which lowercases, strips spaces and drops a
// leading "v" — all lossy. Two ecosystem strings that normalise to one
// qualifier would collide the same way.
//
// The list below must mirror what detectRPMEcosystem, detectDPKGEcosystem and
// detectAlpineEcosystem actually emit; a form this tool never produces cannot
// collide with one it does. Ubuntu is the case that makes this worth stating:
// heretix-api and heretix-management use OSV's "Ubuntu:22.04:LTS" naming, which
// normalises to the same qualifier as "Ubuntu:22.04", but the collectors here
// only ever emit the latter. Should a collector start emitting the LTS form,
// both would have to be added here and this test would fail — correctly, since
// an inventory holding both would produce two entries sharing one PURL.
func TestOSEcosystemsProduceDistinctPURLs(t *testing.T) {
	ecosystems := []string{
		// detectRPMEcosystem
		"AlmaLinux:9", "Rocky Linux:9", "Red Hat:9", "CentOS:9", "Oracle Linux:9",
		// detectDPKGEcosystem
		"Ubuntu:22.04", "Ubuntu:24.04", "Debian:12",
		// detectAlpineEcosystem — including the version-less fallback
		"Alpine:v3.21", "Alpine:",
	}

	seen := map[string]string{} // qualifier → first ecosystem that produced it
	for _, eco := range ecosystems {
		q := ecosystemToDistroQualifier(eco)
		if prev, dup := seen[q]; dup {
			t.Errorf("ecosystems %q and %q both normalise to distro qualifier %q; "+
				"packages from these would share a PURL and therefore a bom-ref", prev, eco, q)
			continue
		}
		seen[q] = eco
	}
}

// TestGenerateCycloneDXMergesCollidingPURLs is the behavioural guard: even when
// the structural invariant is violated, the emitted BOM must stay valid.
func TestGenerateCycloneDXMergesCollidingPURLs(t *testing.T) {
	// The historical Gradle/Maven case: one artifact, two collectors, two
	// ecosystem strings — so Deduplicate keeps both — but one PURL.
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "ubuntu"},
		Packages: []inventory.Package{
			{
				Name: "org.slf4j:slf4j-api", Version: "1.7.36",
				Ecosystem: "Maven", Source: "pom.xml",
				Direct: inventory.BoolPtr(true),
				Deps:   []string{"pkg:maven/org.slf4j/slf4j-simple@1.7.36"},
			},
			{
				Name: "org.slf4j:slf4j-api", Version: "1.7.36",
				Ecosystem: "Gradle", Source: "build.gradle",
				License: "MIT License",
			},
			{
				Name: "org.slf4j:slf4j-simple", Version: "1.7.36",
				Ecosystem: "Maven", Source: "pom.xml",
			},
		},
	}

	bom := GenerateCycloneDX(inv, testGenerator)

	if bom.Components == nil {
		t.Fatal("BOM has no components")
	}
	seen := map[string]bool{}
	for _, c := range *bom.Components {
		if seen[c.BOMRef] {
			t.Errorf("duplicate bom-ref %q — invalid per the CycloneDX spec", c.BOMRef)
		}
		seen[c.BOMRef] = true
	}

	if got, want := len(libraryComponents(bom)), 2; got != want {
		t.Errorf("got %d package components, want %d (the two slf4j-api entries should merge)", got, want)
	}

	// Merging must keep what each entry contributed, not just the first one.
	var merged bool
	for _, c := range *bom.Components {
		if c.PackageURL != "pkg:maven/org.slf4j/slf4j-api@1.7.36" {
			continue
		}
		merged = true
		if c.Licenses == nil {
			t.Error("merged component lost the license contributed by the second entry")
		}
		if c.Properties == nil {
			t.Error("merged component lost the heretix:direct property from the first entry")
		}
	}
	if !merged {
		t.Error("expected a component for pkg:maven/org.slf4j/slf4j-api@1.7.36")
	}

	// Every dependency edge must point at a component that exists, or a
	// consumer cannot resolve the graph.
	if bom.Dependencies == nil {
		t.Fatal("BOM has no dependencies section")
	}
	// The root (metadata.component) is a valid dependency ref too.
	seen[bom.Metadata.Component.BOMRef] = true
	// slf4j-simple comes from pom.xml, which records no dependency graph, so it
	// is in the "unknown" composition instead of having an empty entry.
	if got, want := len(*bom.Dependencies), 2; got != want {
		t.Errorf("got %d dependency entries, want %d (slf4j-api, which has an edge, plus the root)", got, want)
	}
	if bom.Compositions == nil || len(*(*bom.Compositions)[0].Dependencies) != 1 {
		t.Errorf("compositions = %+v, want slf4j-simple as unknown", bom.Compositions)
	}
	for _, d := range *bom.Dependencies {
		if !seen[d.Ref] {
			t.Errorf("dependency ref %q has no matching component", d.Ref)
		}
		if d.Dependencies == nil {
			continue
		}
		for _, dep := range *d.Dependencies {
			if !seen[dep] {
				t.Errorf("dependsOn %q (from %q) has no matching component", dep, d.Ref)
			}
		}
	}
}

// TestGenerateCycloneDXLeavesInventoryUnchanged pins the boundary of the merge.
// The vulnerability API matches on ecosystem, so collapsing entries there would
// drop lookups; the merge must exist only in the emitted BOM.
func TestGenerateCycloneDXLeavesInventoryUnchanged(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "ubuntu"},
		Packages: []inventory.Package{
			{Name: "org.slf4j:slf4j-api", Version: "1.7.36", Ecosystem: "Maven", Source: "pom.xml"},
			{Name: "org.slf4j:slf4j-api", Version: "1.7.36", Ecosystem: "Gradle", Source: "build.gradle"},
		},
	}

	GenerateCycloneDX(inv, testGenerator)

	if got, want := len(inv.Packages), 2; got != want {
		t.Errorf("inventory has %d packages after SBOM generation, want %d — "+
			"the merge must not reach the inventory or the vulnerability API path", got, want)
	}
}

// TestRoundTripThroughCycloneDX guards `check`/`submit`'s ability to read a
// heretix-generated CycloneDX file in place of inventory.json. It checks only
// the fields those two commands actually consume (see checker.Check and
// depgraph.BuildSnapshot) — not every Package field is expected to survive.
func TestRoundTripThroughCycloneDX(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname:  "build-host",
		ScannedAt: "2026-01-01T00:00:00Z",
		OS:        inventory.OSInfo{ID: "ubuntu", VersionID: "22.04", Name: "Ubuntu 22.04"},
		Packages: []inventory.Package{
			{
				Name: "lodash", Version: "4.17.21",
				Ecosystem: "npm", Source: "package-lock.json",
				Direct: inventory.BoolPtr(true), Location: "package-lock.json",
				Deps: []string{"pkg:npm/other@1.0.0"},
			},
			{
				Name: "requests", Version: "2.31.0",
				Ecosystem: "PyPI", Source: "requirements.txt",
				Direct: inventory.BoolPtr(false), Location: "requirements.txt",
			},
			{
				Name: "org.slf4j:slf4j-api", Version: "1.7.36",
				Ecosystem: "Maven", Source: "pom.xml",
				Location: "pom.xml",
			},
			{
				Name: "openssl", Version: "3.0.2-0ubuntu1.15",
				Ecosystem: "Ubuntu:22.04:LTS", Source: "dpkg",
			},
			{
				Name: "plugin:akismet", Version: "5.3.1",
				Ecosystem: "WordPress", Source: "wordpress",
				Location: "/var/www/html/wp-content/plugins/akismet",
			},
		},
	}

	bom := GenerateCycloneDX(inv, testGenerator)
	got := FromCycloneDX(bom)

	if got.Hostname != inv.Hostname {
		t.Errorf("Hostname = %q, want %q", got.Hostname, inv.Hostname)
	}
	if got.OS.ID != inv.OS.ID {
		t.Errorf("OS.ID = %q, want %q (depgraph.BuildSnapshot needs this to rebuild OS package PURLs)", got.OS.ID, inv.OS.ID)
	}

	if len(got.Packages) != len(inv.Packages) {
		t.Fatalf("got %d packages, want %d", len(got.Packages), len(inv.Packages))
	}
	for i, want := range inv.Packages {
		p := got.Packages[i]
		if p.Name != want.Name {
			t.Errorf("package %d: Name = %q, want %q", i, p.Name, want.Name)
		}
		if p.Version != want.Version {
			t.Errorf("package %d: Version = %q, want %q", i, p.Version, want.Version)
		}
		if p.Ecosystem != want.Ecosystem {
			t.Errorf("package %d: Ecosystem = %q, want %q", i, p.Ecosystem, want.Ecosystem)
		}
		if p.Source != want.Source {
			t.Errorf("package %d: Source = %q, want %q", i, p.Source, want.Source)
		}
		if p.Location != want.Location {
			t.Errorf("package %d: Location = %q, want %q", i, p.Location, want.Location)
		}
		gotDirect := "nil"
		if p.Direct != nil {
			gotDirect = fmtBool(*p.Direct)
		}
		wantDirect := "nil"
		if want.Direct != nil {
			wantDirect = fmtBool(*want.Direct)
		}
		if gotDirect != wantDirect {
			t.Errorf("package %d: Direct = %s, want %s", i, gotDirect, wantDirect)
		}
		if len(p.Deps) != len(want.Deps) {
			t.Errorf("package %d: Deps = %v, want %v", i, p.Deps, want.Deps)
		} else {
			for j := range want.Deps {
				if p.Deps[j] != want.Deps[j] {
					t.Errorf("package %d: Deps[%d] = %q, want %q", i, j, p.Deps[j], want.Deps[j])
				}
			}
		}
	}
}

func fmtBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// TestRoundTripPreservesScopeAndCategory covers the two fields the reporting
// pipeline needs back out of an SBOM. Scope was written but never read, so
// every "check <sbom.json>" silently lost the dev-only/non-runtime marking
// that collectors had worked out.
func TestRoundTripPreservesScopeAndCategory(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "debian", VersionID: "13"},
		Packages: []inventory.Package{
			{
				Name: "libbinutils", Version: "2.44-3",
				Ecosystem: "Debian:13", Source: "dpkg",
				SourcePackage: "binutils", Category: "build", Scope: "excluded",
			},
			{
				Name: "libc6", Version: "2.41-12",
				Ecosystem: "Debian:13", Source: "dpkg",
				SourcePackage: "glibc",
			},
			{
				Name: "mocha", Version: "10.0.0",
				Ecosystem: "npm", Source: "package-lock.json",
				Scope: "excluded",
			},
		},
	}

	got := FromCycloneDX(GenerateCycloneDX(inv, testGenerator))
	if len(got.Packages) != len(inv.Packages) {
		t.Fatalf("got %d packages, want %d", len(got.Packages), len(inv.Packages))
	}
	for i, want := range inv.Packages {
		p := got.Packages[i]
		if p.Scope != want.Scope {
			t.Errorf("%s: Scope = %q, want %q", want.Name, p.Scope, want.Scope)
		}
		if p.Category != want.Category {
			t.Errorf("%s: Category = %q, want %q", want.Name, p.Category, want.Category)
		}
		if p.SourcePackage != want.SourcePackage {
			t.Errorf("%s: SourcePackage = %q, want %q", want.Name, p.SourcePackage, want.SourcePackage)
		}
		_ = i
	}
}

// TestGenerateCycloneDXKeepsNonRuntimeComponents guards the CISA 2026 SBOM
// "coverage" expectation: classifying a package as non-runtime must mark it,
// never drop it from the component list.
func TestGenerateCycloneDXKeepsNonRuntimeComponents(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "debian", VersionID: "13"},
		Packages: []inventory.Package{
			{Name: "linux-libc-dev", Version: "6.12.43-1", Ecosystem: "Debian:13", Source: "dpkg",
				SourcePackage: "linux", Category: "kernel", Scope: "excluded"},
		},
	}
	bom := GenerateCycloneDX(inv, testGenerator)
	pkgs := libraryComponents(bom)
	if len(pkgs) != 1 {
		t.Fatalf("expected the kernel-header component to still be present in the BOM, got %v", bom.Components)
	}
	c := pkgs[0]
	if c.Scope != cdx.ScopeExcluded {
		t.Errorf("Scope = %q, want %q", c.Scope, cdx.ScopeExcluded)
	}
	if got := componentProperty(&c, "heretix:category"); got != "kernel" {
		t.Errorf("heretix:category = %q, want %q", got, "kernel")
	}
}

// libraryComponents returns the BOM's package components, leaving out the
// operating-system component that describes the scanned target.
func libraryComponents(bom *cdx.BOM) []cdx.Component {
	var out []cdx.Component
	if bom.Components == nil {
		return out
	}
	for _, c := range *bom.Components {
		if c.Type == cdx.ComponentTypeLibrary {
			out = append(out, c)
		}
	}
	return out
}

// TestGenerateCycloneDXEmitsStandardOSAndDirectEdges covers the two places
// a tool other than heretix reads what heretix otherwise only records in its
// own properties: the operating-system component, and edges from the root to
// each direct dependency.
func TestGenerateCycloneDXEmitsStandardOSAndDirectEdges(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "web-01",
		OS:       inventory.OSInfo{ID: "rocky", VersionID: "9.3", Name: "Rocky Linux 9.3 (Blue Onyx)"},
		Packages: []inventory.Package{
			{Name: "lodash", Version: "4.17.21", Ecosystem: "npm", Source: "package-lock.json", Direct: inventory.BoolPtr(true)},
			{Name: "minimist", Version: "1.2.8", Ecosystem: "npm", Source: "package-lock.json", Direct: inventory.BoolPtr(false)},
			{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Ecosystem: "Rocky Linux:9", Source: "rpm"},
		},
	}
	bom := GenerateCycloneDX(inv, testGenerator)

	var os *cdx.Component
	for i, c := range *bom.Components {
		if c.Type == cdx.ComponentTypeOS {
			os = &(*bom.Components)[i]
		}
	}
	if os == nil {
		t.Fatal("expected an operating-system component")
	}
	if os.Name != "rocky" || os.Version != "9.3" || os.Description != inv.OS.Name {
		t.Errorf("OS component = %s %s %q, want rocky 9.3 %q", os.Name, os.Version, os.Description, inv.OS.Name)
	}

	rootRef := bom.Metadata.Component.BOMRef
	if rootRef == "" {
		t.Fatal("metadata.component has no bom-ref for dependencies to point from")
	}
	var rootDeps []string
	found := false
	for _, d := range *bom.Dependencies {
		if d.Ref == rootRef {
			found = true
			rootDeps = *d.Dependencies
		}
	}
	if !found {
		t.Fatal("expected a dependency entry for the root")
	}
	if len(rootDeps) != 1 || rootDeps[0] != "pkg:npm/lodash@4.17.21" {
		t.Errorf("root dependsOn = %v, want only the direct dependency lodash", rootDeps)
	}

	// Reading the SBOM back must not turn the OS component into a package.
	if got := FromCycloneDX(bom); len(got.Packages) != len(inv.Packages) {
		t.Errorf("round trip: got %d packages, want %d", len(got.Packages), len(inv.Packages))
	}
}

func TestGenerateCycloneDXOmitsWhatIsUnknown(t *testing.T) {
	// A project-directory scan: no OS detected, and no collector that knows directness.
	inv := &inventory.Inventory{
		Hostname: "src",
		Packages: []inventory.Package{
			{Name: "requests", Version: "2.31.0", Ecosystem: "PyPI", Source: "requirements.txt"},
		},
	}
	bom := GenerateCycloneDX(inv, testGenerator)
	for _, c := range *bom.Components {
		if c.Type == cdx.ComponentTypeOS {
			t.Errorf("unexpected operating-system component %q with no OS detected", c.Name)
		}
	}
	for _, d := range *bom.Dependencies {
		if d.Ref == bom.Metadata.Component.BOMRef {
			t.Errorf("unexpected root dependency entry %v — an empty dependsOn would claim \"no dependencies\", not \"unknown\"", *d.Dependencies)
		}
	}
}

// TestPackagePURLRPMArchAndEpoch pins the RPM PURL shape a consumer of a
// heretix SBOM needs: an arch qualifier (Rocky/Oracle Linux advisory data is
// keyed on exact arch, so without it nothing matches) and the epoch as a
// qualifier rather than inside the version (a consumer reading only the
// version would compare the package as epoch 0, false-positiving every fix
// released under a higher epoch).
func TestPackagePURLRPMArchAndEpoch(t *testing.T) {
	tests := []struct {
		name string
		pkg  inventory.Package
		want string
	}{
		{
			name: "epoch and arch",
			pkg:  inventory.Package{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Ecosystem: "Rocky Linux:9", Source: "rpm", Arch: "x86_64"},
			want: "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rockylinux-9&epoch=1",
		},
		{
			name: "no epoch",
			pkg:  inventory.Package{Name: "glibc", Version: "2.34-83.el9.7", Ecosystem: "Rocky Linux:9", Source: "rpm", Arch: "x86_64"},
			want: "pkg:rpm/rocky/glibc@2.34-83.el9.7?arch=x86_64&distro=rockylinux-9",
		},
		{
			name: "no arch recorded (inventory from an older heretix-cli)",
			pkg:  inventory.Package{Name: "glibc", Version: "2.34-83.el9.7", Ecosystem: "Rocky Linux:9", Source: "rpm"},
			want: "pkg:rpm/rocky/glibc@2.34-83.el9.7?distro=rockylinux-9",
		},
		{
			// Only RPM is changed: dpkg's own epoch handling is unaffected.
			name: "dpkg keeps its epoch in the version",
			pkg:  inventory.Package{Name: "bsdutils", Version: "1:2.38.1-5+deb12u3", Ecosystem: "Debian:12", Source: "dpkg", Arch: "amd64"},
			want: "pkg:deb/debian/bsdutils@1:2.38.1-5+deb12u3?distro=debian-12",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			osID := "rocky"
			if tt.pkg.Source == "dpkg" {
				osID = "debian"
			}
			if got := PackagePURL(tt.pkg, osID); got != tt.want {
				t.Errorf("PackagePURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

// The Windows OS package keeps MSRC's product name, spaces and all, since that
// is what heretix-api matches on; only the PURL percent-encodes it.
func TestWindowsServerPURLAndRoundTrip(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "windows", VersionID: "10.0.20348.5761"},
		Packages: []inventory.Package{
			{Name: "Windows Server 2022 (Server Core installation)", Version: "10.0.20348.5761", Ecosystem: "advisory",
				Source: "windows-registry", Location: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`},
		},
	}
	want := "pkg:generic/microsoft/Windows%20Server%202022%20%28Server%20Core%20installation%29@10.0.20348.5761"
	if got := PackagePURL(inv.Packages[0], "windows"); got != want {
		t.Errorf("PackagePURL() = %q, want %q", got, want)
	}

	got := FromCycloneDX(GenerateCycloneDX(inv, testGenerator)).Packages
	if len(got) != 1 || got[0].Name != inv.Packages[0].Name || got[0].Version != inv.Packages[0].Version ||
		got[0].Ecosystem != "advisory" || got[0].Source != "windows-registry" || got[0].Location != inv.Packages[0].Location {
		t.Errorf("round trip = %+v, want %+v", got, inv.Packages[0])
	}
}

// The .NET Framework of a Windows Server gets the same generic Microsoft PURL,
// named as MSRC's product per release, and survives a round trip.
func TestDotNetFrameworkPURLAndRoundTrip(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "windows", VersionID: "10.0.26100.34034"},
		Packages: []inventory.Package{
			{Name: "Microsoft .NET Framework 4.8.1 on Windows Server 2025", Version: "4.8.9366.0", Ecosystem: "advisory",
				Source: "windows-files", Location: `C:\Windows\Microsoft.NET\Framework64\v4.0.30319`},
		},
	}
	want := "pkg:generic/microsoft/Microsoft%20.NET%20Framework%204.8.1%20on%20Windows%20Server%202025@4.8.9366.0"
	if got := PackagePURL(inv.Packages[0], "windows"); got != want {
		t.Errorf("PackagePURL() = %q, want %q", got, want)
	}
	got := FromCycloneDX(GenerateCycloneDX(inv, testGenerator)).Packages
	if len(got) != 1 || got[0].Name != inv.Packages[0].Name || got[0].Version != inv.Packages[0].Version ||
		got[0].Ecosystem != "advisory" || got[0].Source != "windows-files" {
		t.Errorf("round trip = %+v, want %+v", got, inv.Packages[0])
	}
}

// The installed features travel with the OS package, and "none installed"
// stays distinct from "not read".
func TestRoundTripPreservesWindowsFeatures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		features []string
	}{
		{"some installed", []string{"DNS-Server-Full-Role", "NetFx4"}},
		{"none installed", []string{}},
		{"not read", nil},
	} {
		inv := &inventory.Inventory{Packages: []inventory.Package{
			{Name: "Windows Server 2022", Version: "10.0.20348.5761", Ecosystem: "advisory", Source: "windows-registry", Features: tc.features},
		}}
		got := FromCycloneDX(GenerateCycloneDX(inv, testGenerator)).Packages[0].Features
		if (got == nil) != (tc.features == nil) || len(got) != len(tc.features) {
			t.Errorf("%s: Features = %#v, want %#v", tc.name, got, tc.features)
			continue
		}
		for i := range got {
			if got[i] != tc.features[i] {
				t.Errorf("%s: Features = %#v, want %#v", tc.name, got, tc.features)
			}
		}
	}
}

func TestRoundTripPreservesRPMArchAndEpoch(t *testing.T) {
	inv := &inventory.Inventory{
		OS: inventory.OSInfo{ID: "rocky", VersionID: "9.3"},
		Packages: []inventory.Package{
			{Name: "openssl-libs", Version: "1:3.0.7-24.el9", Ecosystem: "Rocky Linux:9", Source: "rpm", Arch: "x86_64"},
		},
	}
	bom := GenerateCycloneDX(inv, testGenerator)
	pkgs := libraryComponents(bom)
	if len(pkgs) != 1 || pkgs[0].Version != "1:3.0.7-24.el9" {
		t.Fatalf("component version = %v, want the epoch kept as rpm displays it", pkgs)
	}
	got := FromCycloneDX(bom).Packages[0]
	if got.Version != "1:3.0.7-24.el9" || got.Arch != "x86_64" {
		t.Errorf("round trip: Version=%q Arch=%q, want 1:3.0.7-24.el9 x86_64", got.Version, got.Arch)
	}
}

// The source package and its version, when it differs from the binary's,
// survive collect -> SBOM -> check: heretix-api matches Debian and Ubuntu
// packages by them.
func TestRoundTripPreservesSourceVersion(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "host",
		OS:       inventory.OSInfo{ID: "debian", VersionID: "13", Name: "Debian GNU/Linux 13 (trixie)"},
		Packages: []inventory.Package{
			{Name: "dmsetup", Version: "2:1.02.205-2", Ecosystem: "Debian:13", Source: "dpkg", SourcePackage: "lvm2", SourceVersion: "2.03.31-2"},
			{Name: "mount", Version: "2.41-5", Ecosystem: "Debian:13", Source: "dpkg", SourcePackage: "util-linux"},
		},
	}
	back := FromCycloneDX(GenerateCycloneDX(inv, testGenerator))
	got := map[string][2]string{}
	for _, p := range back.Packages {
		got[p.Name] = [2]string{p.SourcePackage, p.SourceVersion}
	}
	if got["dmsetup"] != [2]string{"lvm2", "2.03.31-2"} || got["mount"] != [2]string{"util-linux", ""} {
		t.Errorf("round trip lost the source: %v", got)
	}
}

var testGenerator = Generator{Name: "heretix-cli", Version: "test", Lifecycle: cdx.LifecyclePhaseOperations}

// TestGenerateCycloneDXSaysHowItWasMade covers CISA's 2026 minimum elements
// for the SBOM itself: its version, the tool that wrote it, and the lifecycle
// phase its data comes from.
func TestGenerateCycloneDXSaysHowItWasMade(t *testing.T) {
	inv := &inventory.Inventory{Hostname: "host1", OS: inventory.OSInfo{ID: "debian", VersionID: "13"}}
	gen := Generator{Name: "rpmqa2sbom", Version: "abc1234", Lifecycle: cdx.LifecyclePhaseOperations}
	first, second := GenerateCycloneDX(inv, gen), GenerateCycloneDX(inv, gen)

	if !strings.HasPrefix(first.SerialNumber, "urn:uuid:") {
		t.Errorf("serialNumber = %q, want a urn:uuid", first.SerialNumber)
	}
	if first.SerialNumber == second.SerialNumber {
		t.Error("two runs share a serialNumber; each run is a new SBOM")
	}
	if first.Version != 1 {
		t.Errorf("version = %d, want 1", first.Version)
	}

	tools := first.Metadata.Tools
	if tools.Tools != nil {
		t.Error("the deprecated tools[] array is still written")
	}
	if tools.Components == nil || len(*tools.Components) != 1 {
		t.Fatalf("tools.components = %+v, want one", tools.Components)
	}
	if c := (*tools.Components)[0]; c.Name != "rpmqa2sbom" || c.Version != "abc1234" || c.Group != "heretix" || c.Type != cdx.ComponentTypeApplication {
		t.Errorf("tool = %+v, want application heretix/rpmqa2sbom abc1234", c)
	}

	if l := first.Metadata.Lifecycles; l == nil || len(*l) != 1 || (*l)[0].Phase != cdx.LifecyclePhaseOperations {
		t.Errorf("lifecycles = %+v, want [operations]", l)
	}
	if GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test"}).Metadata.Lifecycles != nil {
		t.Error("lifecycles written without a phase")
	}

	if first.Metadata.Authors != nil {
		t.Error("an author was written although none was given")
	}
	withAuthor := GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test", Author: "Example Corp"})
	if a := withAuthor.Metadata.Authors; a == nil || len(*a) != 1 || (*a)[0].Name != "Example Corp" {
		t.Errorf("authors = %+v, want Example Corp", a)
	}
}

// TestGenerateCycloneDXStatesUnknownDependencies: an OS package's dependencies
// are not collected, so it must not get an empty dependency entry (which reads
// as "depends on nothing") but be listed in an "unknown" composition. A package
// from a source with a dependency graph keeps its entry, even when empty.
func TestGenerateCycloneDXStatesUnknownDependencies(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "host1",
		OS:       inventory.OSInfo{ID: "debian", VersionID: "13"},
		Packages: []inventory.Package{
			{Name: "curl", Version: "8.14.1-2", Ecosystem: "Debian:13", Source: "dpkg"},
			{Name: "left-pad", Version: "1.3.0", Ecosystem: "npm", Source: "package-lock.json"},
		},
	}
	bom := GenerateCycloneDX(inv, testGenerator)
	curl := PackagePURL(inv.Packages[0], "debian")
	leftPad := PackagePURL(inv.Packages[1], "debian")

	refs := map[string]bool{}
	for _, d := range *bom.Dependencies {
		refs[d.Ref] = true
	}
	if refs[curl] {
		t.Error("the dpkg package has a dependency entry; its dependencies are unknown")
	}
	if !refs[leftPad] {
		t.Error("the package-lock.json package lost its (empty) dependency entry")
	}
	if bom.Compositions == nil || len(*bom.Compositions) != 1 {
		t.Fatalf("compositions = %+v, want one", bom.Compositions)
	}
	c := (*bom.Compositions)[0]
	if c.Aggregate != cdx.CompositionAggregateUnknown || c.Dependencies == nil || len(*c.Dependencies) != 1 || string((*c.Dependencies)[0]) != curl {
		t.Errorf("composition = %+v, want unknown for %s only", c, curl)
	}
}

// TestGenerateCycloneDXWritesSupplier: the producer the package manager
// recorded becomes the component's supplier; an unknown one is left out.
func TestGenerateCycloneDXWritesSupplier(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "host1",
		OS:       inventory.OSInfo{ID: "rhel", VersionID: "9.8"},
		Packages: []inventory.Package{
			{Name: "bash", Version: "5.1.8-9.el9", Ecosystem: "Red Hat:9", Source: "rpm", Arch: "x86_64", Supplier: "Red Hat, Inc."},
			{Name: "requests", Version: "2.31.0", Ecosystem: "PyPI", Source: "requirements.txt"},
		},
	}
	for _, c := range libraryComponents(GenerateCycloneDX(inv, testGenerator)) {
		switch c.Name {
		case "bash":
			if c.Supplier == nil || c.Supplier.Name != "Red Hat, Inc." {
				t.Errorf("bash supplier = %+v, want Red Hat, Inc.", c.Supplier)
			}
		case "requests":
			if c.Supplier != nil {
				t.Errorf("requests supplier = %+v, want none (unknown)", c.Supplier)
			}
		}
	}
}

func TestBuildRevision(t *testing.T) {
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "e0db3d4aabbccdd"}
	cases := []struct {
		settings []debug.BuildSetting
		want     string
	}{
		{[]debug.BuildSetting{rev, {Key: "vcs.modified", Value: "false"}}, "e0db3d4"},
		{[]debug.BuildSetting{rev, {Key: "vcs.modified", Value: "true"}}, "e0db3d4, modified"},
		{nil, "unknown"},
	}
	for _, c := range cases {
		if got := buildRevision(c.settings); got != c.want {
			t.Errorf("buildRevision(%v) = %q, want %q", c.settings, got, c.want)
		}
	}
}

// TestGenerateCycloneDXDependsOnHasNoDuplicates: the CycloneDX schema rejects a
// repeated dependsOn entry, and a package can name one dependency twice.
func TestGenerateCycloneDXDependsOnHasNoDuplicates(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "host1",
		Packages: []inventory.Package{
			{Name: "pyjwt", Version: "2.10.1", Ecosystem: "PyPI", Source: "dist-info",
				Deps: []string{"pkg:pypi/cryptography@43.0.0", "pkg:pypi/cryptography@43.0.0", "pkg:pypi/idna@3.10"}},
			{Name: "cryptography", Version: "43.0.0", Ecosystem: "PyPI", Source: "dist-info"},
			{Name: "idna", Version: "3.10", Ecosystem: "PyPI", Source: "dist-info"},
		},
	}
	for _, d := range *GenerateCycloneDX(inv, testGenerator).Dependencies {
		if d.Dependencies == nil || !strings.Contains(d.Ref, "pyjwt") {
			continue
		}
		if got := *d.Dependencies; len(got) != 2 || got[0] != "pkg:pypi/cryptography@43.0.0" || got[1] != "pkg:pypi/idna@3.10" {
			t.Errorf("dependsOn = %v, want cryptography and idna once each, in order", got)
		}
	}
}

// TestGenerateCycloneDXStatesOSDependenciesWhenResolved: an OS package whose
// collector read the package database gets a dependencies entry, even an
// empty one, since "no dependencies" is then a fact; one from a source that
// only listed packages (a contrib converter) stays among the unknowns.
func TestGenerateCycloneDXStatesOSDependenciesWhenResolved(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "host",
		OS:       inventory.OSInfo{ID: "almalinux", VersionID: "9.3", Name: "AlmaLinux 9.3"},
		Packages: []inventory.Package{
			{Name: "basesystem", Version: "11-13.el9", Ecosystem: "AlmaLinux:9", Source: "rpm", Arch: "noarch", DepsResolved: true, Direct: inventory.BoolPtr(true)},
			{Name: "zlib", Version: "1.2.11-40.el9", Ecosystem: "AlmaLinux:9", Source: "rpm", Arch: "x86_64"},
		},
	}
	bom := GenerateCycloneDX(inv, testGenerator)
	const base = "pkg:rpm/almalinux/basesystem@11-13.el9?arch=noarch&distro=almalinux-9"
	const zlib = "pkg:rpm/almalinux/zlib@1.2.11-40.el9?arch=x86_64&distro=almalinux-9"
	entries := map[string][]string{}
	for _, d := range *bom.Dependencies {
		entries[d.Ref] = *d.Dependencies
	}
	if deps, ok := entries[base]; !ok || len(deps) != 0 {
		t.Errorf("basesystem dependencies entry = %v, %v; want an empty entry", deps, ok)
	}
	if _, ok := entries[zlib]; ok {
		t.Errorf("zlib has a dependencies entry, but nobody resolved its dependencies")
	}
	if root := entries[bom.Metadata.Component.BOMRef]; len(root) != 1 || root[0] != base {
		t.Errorf("root dependsOn = %v, want [%s]", root, base)
	}
	if bom.Compositions == nil || len(*(*bom.Compositions)[0].Dependencies) != 1 || string((*(*bom.Compositions)[0].Dependencies)[0]) != zlib {
		t.Errorf("compositions = %+v, want zlib alone as unknown", bom.Compositions)
	}

	// Read back, the distinction survives.
	got := FromCycloneDX(bom)
	for _, p := range got.Packages {
		if want := p.Name == "basesystem"; p.DepsResolved != want {
			t.Errorf("%s: DepsResolved after round trip = %v, want %v", p.Name, p.DepsResolved, want)
		}
	}
}

// TestRuntimeFactsRoundTrip: the four runtime facts survive writing the SBOM
// and reading it back, and are absent from a package that has none.
func TestRuntimeFactsRoundTrip(t *testing.T) {
	inv := &inventory.Inventory{
		Hostname: "web-1",
		OS:       inventory.OSInfo{ID: "debian", VersionID: "13", Name: "Debian GNU/Linux 13"},
		Packages: []inventory.Package{
			{Name: "libssl3t64", Version: "3.5.1-1", Ecosystem: "Debian:13", Source: "dpkg",
				InUse: inventory.BoolPtr(true), UsedBy: []string{"nginx.service", "ssh.service"},
				NeedsRestart: true, RestartNeededBy: []string{"ssh.service"}},
			{Name: "tzdata", Version: "2025b-4", Ecosystem: "Debian:13", Source: "dpkg"},
		},
	}
	got := map[string]inventory.Package{}
	for _, p := range FromCycloneDX(GenerateCycloneDX(inv, testGenerator)).Packages {
		got[p.Name] = p
	}
	ssl := got["libssl3t64"]
	if ssl.InUse == nil || !*ssl.InUse || !ssl.NeedsRestart ||
		strings.Join(ssl.UsedBy, ",") != "nginx.service,ssh.service" || strings.Join(ssl.RestartNeededBy, ",") != "ssh.service" {
		t.Errorf("libssl3t64 after round trip = %+v", ssl)
	}
	tz := got["tzdata"]
	if tz.InUse != nil || tz.NeedsRestart || tz.UsedBy != nil || tz.RestartNeededBy != nil {
		t.Errorf("tzdata gained runtime facts it never had: %+v", tz)
	}
}

// TestRoundTripKeepsTheImagePlatform: the platform an image was read for is in the SBOM,
// so that two SBOMs of one tag (packages differ between linux/amd64 and linux/arm64) can be
// told apart, and is read back from it.
func TestRoundTripKeepsTheImagePlatform(t *testing.T) {
	inv := &inventory.Inventory{
		Type:          "docker_image",
		Hostname:      "php:8.4-cli",
		ScannedAt:     "2026-01-01T00:00:00Z",
		ImageDigest:   "sha256:" + strings.Repeat("a", 64),
		ImagePlatform: "linux/arm64",
		OS:            inventory.OSInfo{ID: "debian", VersionID: "13", Name: "Debian GNU/Linux 13 (trixie)"},
	}
	back := FromCycloneDX(GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test"}))
	if back.ImagePlatform != "linux/arm64" {
		t.Errorf("ImagePlatform = %q, want linux/arm64", back.ImagePlatform)
	}

	inv.ImagePlatform = ""
	bom := GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test"})
	for _, p := range *bom.Metadata.Component.Properties {
		if p.Name == "heretix:image-platform" {
			t.Errorf("an image that does not say its platform got %s = %q", p.Name, p.Value)
		}
	}
}

// TestRoundTripKeepsTheNewestBase: what collect --check-rebuild found is in the SBOM, and an SBOM
// collected without it says nothing of a base.
func TestRoundTripKeepsTheNewestBase(t *testing.T) {
	built := time.Date(2026, 12, 19, 2, 49, 44, 0, time.UTC)
	inv := &inventory.Inventory{
		Type: "docker_image", Hostname: "app:1", ScannedAt: "2027-01-01T00:00:00Z", OS: inventory.OSInfo{ID: "debian"},
		NewestBase: &inventory.NewestBase{Name: "node:22-slim", Built: built, Ecosystem: "Debian:12"},
		Packages: []inventory.Package{
			{Name: "libssl3", Version: "3.0.1", Ecosystem: "Debian:12", Source: "dpkg", InNewestBase: &inventory.BaseVersion{Version: "3.0.9", SourceVersion: "3.0.8"}},
			{Name: "bash", Version: "5.2", Ecosystem: "Debian:12", Source: "dpkg"},
		},
	}
	back := FromCycloneDX(GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test"}))
	if back.NewestBase == nil || *back.NewestBase != *inv.NewestBase {
		t.Errorf("newest base = %+v, want %+v", back.NewestBase, inv.NewestBase)
	}
	if got := back.Packages[0].InNewestBase; got == nil || *got != *inv.Packages[0].InNewestBase {
		t.Errorf("libssl3 in the newest base = %+v", got)
	}
	if back.Packages[1].InNewestBase != nil {
		t.Errorf("bash gained a version: %+v", back.Packages[1].InNewestBase)
	}

	inv.NewestBase, inv.Packages[0].InNewestBase = nil, nil
	var out bytes.Buffer
	if err := cdx.NewBOMEncoder(&out, cdx.BOMFileFormatJSON).Encode(GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test"})); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "newest-base") {
		t.Error("an SBOM collected without --check-rebuild mentions a newest base")
	}
}

// WordPress software is "<kind>:<slug>" in the inventory, and the kind is the
// PURL's namespace, as a Maven groupId is.
func TestWordPressPURL(t *testing.T) {
	for name, want := range map[string]string{
		"plugin:akismet":     "pkg:wordpress/plugin/akismet@5.3.1",
		"theme:twentytwenty": "pkg:wordpress/theme/twentytwenty@5.3.1",
		"core:wordpress":     "pkg:wordpress/core/wordpress@5.3.1",
	} {
		got := PackagePURL(inventory.Package{Name: name, Version: "5.3.1", Ecosystem: "WordPress", Source: "wordpress"}, "")
		if got != want {
			t.Errorf("PackagePURL(%q) = %q, want %q", name, got, want)
		}
	}

	bom := GenerateCycloneDX(&inventory.Inventory{Packages: []inventory.Package{
		{Name: "plugin:akismet", Version: "5.3.1", Ecosystem: "WordPress", Source: "wordpress"},
	}}, testGenerator)
	for _, c := range *bom.Components {
		if c.PackageURL == "pkg:wordpress/plugin/akismet@5.3.1" && c.Name != "akismet" {
			t.Errorf("component name = %q, want the slug alone", c.Name)
		}
	}
}

// A runtime outside any package manager gets a pkg:generic PURL of its own per
// runtime; the component name stays the heretix-api catalog name.
func TestRuntimePURLs(t *testing.T) {
	for _, c := range []struct {
		p    inventory.Package
		want string
	}{
		{inventory.Package{Name: "Node.js", Version: "22.23.5", Ecosystem: "product", Source: "nodejs-install"}, "pkg:generic/nodejs/node@22.23.5"},
		{inventory.Package{Name: "Python", Version: "3.13.18", Ecosystem: "product", Source: "python-install"}, "pkg:generic/python/cpython@3.13.18"},
		{inventory.Package{Name: "Java", Version: "21.0.13.1", Source: "java-install"}, "pkg:generic/java/java@21.0.13.1"},
	} {
		if got := PackagePURL(c.p, "debian"); got != c.want {
			t.Errorf("%s: PURL = %s, want %s", c.p.Name, got, c.want)
		}
	}
}
