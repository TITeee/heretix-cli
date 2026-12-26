package sbom

import (
	"reflect"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/TITeee/heretix-cli/inventory"
)

// Installed programs are components of the SBOM that no reader checks, and
// come back apart from the packages.
func TestInstalledProgramsRoundTrip(t *testing.T) {
	program := func(name, version, supplier string) inventory.Package {
		return inventory.Package{
			Name: name, Version: version, Supplier: supplier, Location: `HKLM\x\` + name,
			Source: inventory.SourceInstalledProgram, Category: inventory.CategoryInstalledProgram, Scope: "excluded",
			InstalledFor: []string{"All users", `WIN\taro`},
		}
	}
	inv := &inventory.Inventory{
		Hostname: "win",
		Packages: []inventory.Package{{Name: "Windows Server 2022", Version: "10.0.20348.6016", Ecosystem: "advisory", Source: "windows-registry"}},
		Programs: []inventory.Package{program("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"), program("日本語 Agent", "", "")},
	}
	bom := GenerateCycloneDX(inv, Generator{Name: "heretix-cli", Version: "test"})

	byName := map[string]cdx.Component{}
	for _, c := range *bom.Components {
		byName[c.Name] = c
	}
	zip := byName["7-Zip 24.08 (x64)"]
	if zip.PackageURL != "pkg:generic/7-Zip%2024.08%20%28x64%29@24.08" || zip.Type != cdx.ComponentTypeApplication || zip.Scope != cdx.ScopeExcluded {
		t.Errorf("purl %q, type %q, scope %q", zip.PackageURL, zip.Type, zip.Scope)
	}
	if got := PackagePURL(program("Visual C++ @x64", "14.44+1", ""), ""); got != "pkg:generic/Visual%20C%2B%2B%20%40x64@14.44%2B1" {
		t.Errorf("purl %q", got)
	}
	if byName["Windows Server 2022"].Type != cdx.ComponentTypeLibrary {
		t.Error("a package's component type changed")
	}

	back := FromCycloneDX(bom)
	if len(back.Packages) != 1 || len(back.Programs) != 2 {
		t.Fatalf("read back %d packages and %d programs, want 1 and 2", len(back.Packages), len(back.Programs))
	}
	if !reflect.DeepEqual([]string{back.Programs[0].Name, back.Programs[0].Version, back.Programs[0].Supplier}, []string{"7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"}) {
		t.Errorf("read back %+v", back.Programs[0])
	}
	if got := back.Programs[0].InstalledFor; !reflect.DeepEqual(got, []string{"All users", `WIN\taro`}) {
		t.Errorf("installed for %q", got)
	}
}
