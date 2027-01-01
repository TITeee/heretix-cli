package collector

import (
	"strings"
	"testing"
)

func TestDotNet4ReleaseName(t *testing.T) {
	for release, want := range map[uint64]string{
		533509: "4.8.1", // Windows Server 2025, December 2026
		533320: "4.8.1",
		528449: "4.8",
		528040: "4.8",
		461814: "4.7.2",
		461308: "4.7.1",
		460805: "4.7",
		394802: "4.6.2",
		394271: "", // 4.6.1, not imported
	} {
		if got := dotNet4ReleaseName(release); got != want {
			t.Errorf("dotNet4ReleaseName(%d) = %q, want %q", release, got, want)
		}
	}
}

func TestHighestRuntimeVersion(t *testing.T) {
	// The December 2026 Windows Server 2025 directory, in short: most files at
	// the release build, some at earlier updates, Microsoft.JScript.dll at 14.x.
	versions := []fileVersion{
		{4, 8, 9221, 0}, {4, 8, 9363, 0}, {4, 8, 9366, 0}, {4, 8, 9032, 0}, {14, 8, 9366, 0}, {12, 0, 52519, 0},
	}
	got, ok := highestRuntimeVersion(versions, 4)
	if !ok || got.String() != "4.8.9366.0" {
		t.Errorf("4.x = %v, %v; want 4.8.9366.0", got, ok)
	}
	if _, ok := highestRuntimeVersion(versions, 2); ok {
		t.Error("found a CLR 2.0 version among 4.x files")
	}
	// Each number compares as a number, not as text.
	got, _ = highestRuntimeVersion([]fileVersion{{2, 0, 50727, 9192}, {2, 0, 50727, 8990}, {2, 0, 50727, 10000}}, 2)
	if got.String() != "2.0.50727.10000" {
		t.Errorf("3.5 = %v, want 2.0.50727.10000", got)
	}
}

func TestDotNetFrameworkPackages(t *testing.T) {
	in := dotNetFrameworkInstall{
		Has4: true, Release4: 533509, Dir4: `C:\Windows\Microsoft.NET\Framework64\v4.0.30319`,
		Versions4: []fileVersion{{4, 8, 9221, 0}, {4, 8, 9366, 0}, {14, 8, 9366, 0}},
		Has35:     true, Dir35: `C:\Windows\Microsoft.NET\Framework64\v2.0.50727`,
		Versions35: []fileVersion{{2, 0, 50727, 9192}},
	}
	pkgs, unread, warnings := dotNetFrameworkPackages("2025", in)
	if len(unread)+len(warnings) != 0 {
		t.Errorf("unread = %v, warnings = %v", unread, warnings)
	}
	got := map[string]string{}
	for _, p := range pkgs {
		got[p.Name] = p.Version
		if p.Ecosystem != "advisory" || p.Supplier != "Microsoft Corporation" {
			t.Errorf("%s: ecosystem %q supplier %q", p.Name, p.Ecosystem, p.Supplier)
		}
	}
	want := map[string]string{
		"Microsoft .NET Framework 4.8.1 on Windows Server 2025": "4.8.9366.0",
		"Microsoft .NET Framework 3.5 on Windows Server 2025":   "2.0.50727.9192",
	}
	if len(got) != len(want) {
		t.Fatalf("packages = %v, want %v", got, want)
	}
	for name, v := range want {
		if got[name] != v {
			t.Errorf("%s = %q, want %q", name, got[name], v)
		}
	}
}

func TestDotNetFrameworkPackagesLeftOut(t *testing.T) {
	// 4.6.1 is not imported; 3.5 registered but its directory unreadable.
	pkgs, unread, warnings := dotNetFrameworkPackages("2016", dotNetFrameworkInstall{
		Has4: true, Release4: 394271, Has35: true, Dir35: `C:\Windows\Microsoft.NET\Framework64\v2.0.50727`,
	})
	if len(pkgs) != 0 {
		t.Errorf("packages = %v, want none", pkgs)
	}
	if len(unread) != 1 || !strings.Contains(unread[0], "3.5 on Windows Server 2016: no file version") || len(warnings) != 1 || !strings.Contains(warnings[0], "older than 4.6.2") {
		t.Errorf("unread = %q, warnings = %q", unread, warnings)
	}
}
