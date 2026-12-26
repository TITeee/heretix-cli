package collector

import (
	"slices"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

func TestInstalledPrograms(t *testing.T) {
	got := installedPrograms([]uninstallEntry{
		{Key: `HKLM\x\zip`, DisplayName: "7-Zip 24.08 (x64)", DisplayVersion: "24.08", Publisher: "Igor Pavlov"},
		{DisplayName: "7-Zip 24.08 (x64)", DisplayVersion: "24.08"}, // the same one in the 32-bit view
		{DisplayName: "7-Zip 19.00", DisplayVersion: "19.00"},       // another version beside it
		{DisplayName: " Agent ", DisplayVersion: ""},                // no version registered
		{DisplayVersion: "1.0"},                                                   // no name: not shown by Windows
		{DisplayName: "Hidden part", SystemComponent: true},                       //
		{DisplayName: "Update for X (KB1)", ParentKeyName: "X"},                   //
		{DisplayName: "Hotfix for Y", ReleaseType: "Hotfix", DisplayVersion: "1"}, //
	})
	want := []string{"7-Zip 19.00|19.00", "7-Zip 24.08 (x64)|24.08", "Agent|"}
	if len(got) != len(want) {
		t.Fatalf("got %d programs, want %d: %+v", len(got), len(want), got)
	}
	for i, p := range got {
		if p.Name+"|"+p.Version != want[i] {
			t.Errorf("program %d = %q %q, want %s", i, p.Name, p.Version, want[i])
		}
		if p.Category != inventory.CategoryInstalledProgram || p.Scope != "excluded" || p.Ecosystem != "" {
			t.Errorf("%s: category %q, scope %q, ecosystem %q", p.Name, p.Category, p.Scope, p.Ecosystem)
		}
	}
	if zip := got[1]; zip.Supplier != "Igor Pavlov" || zip.Location != `HKLM\x\zip` {
		t.Errorf("supplier %q, location %q", zip.Supplier, zip.Location)
	}
}

func TestSplitPrograms(t *testing.T) {
	rest, programs := splitPrograms([]inventory.Package{
		{Name: "Windows Server 2022"}, {Name: "7-Zip", Category: inventory.CategoryInstalledProgram},
	})
	if len(rest) != 1 || rest[0].Name != "Windows Server 2022" || len(programs) != 1 || programs[0].Name != "7-Zip" {
		t.Errorf("rest %+v, programs %+v", rest, programs)
	}
}

func TestInstalledPrograms_InstalledFor(t *testing.T) {
	got := installedPrograms([]uninstallEntry{
		{DisplayName: "Tool", DisplayVersion: "1", InstalledFor: `WIN\taro`},
		{DisplayName: "Tool", DisplayVersion: "1", InstalledFor: `WIN\hanako`},
		{DisplayName: "Tool", DisplayVersion: "1", InstalledFor: allUsers},
		{DisplayName: "Tool", DisplayVersion: "1", InstalledFor: allUsers}, // the other view
		{DisplayName: "Tool", DisplayVersion: "2", InstalledFor: `WIN\taro`},
	})
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if want := []string{allUsers, `WIN\hanako`, `WIN\taro`}; !slices.Equal(got[0].InstalledFor, want) {
		t.Errorf("installed for %q, want %q", got[0].InstalledFor, want)
	}
	if want := []string{`WIN\taro`}; !slices.Equal(got[1].InstalledFor, want) {
		t.Errorf("installed for %q, want %q", got[1].InstalledFor, want)
	}
}
