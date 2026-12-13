package collector

import (
	"strings"
	"testing"
)

func TestSQLServerPackages(t *testing.T) {
	pkgs, warnings := sqlServerPackages([]sqlServerInstance{
		{Name: "MSSQLSERVER", Dir: `C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL`, PatchLevel: "16.0.4335.5"},
		{Name: "SQL2019", Dir: `D:\SQL2019\MSSQL`, PatchLevel: "15.0.2220.5"},
	})
	if len(warnings) != 0 || len(pkgs) != 2 {
		t.Fatalf("got %v, %v", pkgs, warnings)
	}
	p := pkgs[0]
	if p.Name != "Microsoft SQL Server" || p.Version != "16.0.4335.5" || p.Ecosystem != "advisory" || p.Source != "windows-registry" || p.Location == "" {
		t.Errorf("package = %+v", p)
	}
	if pkgs[1].Version != "15.0.2220.5" || pkgs[1].Location != `D:\SQL2019\MSSQL` {
		t.Errorf("second instance = %+v", pkgs[1])
	}
}

func TestSQLServerPackagesLeftOut(t *testing.T) {
	// No instance: nothing to report, nothing to warn about.
	if pkgs, w := sqlServerPackages(nil); pkgs != nil || w != nil {
		t.Errorf("none: %v, %v", pkgs, w)
	}
	// An unreadable or odd build is left out with a warning naming the instance; the others stay.
	pkgs, w := sqlServerPackages([]sqlServerInstance{
		{Name: "BAD", PatchLevel: ""},
		{Name: "ODD", PatchLevel: "16.0"},
		{Name: "GOOD", PatchLevel: "14.0.3580.5"},
	})
	if len(pkgs) != 1 || pkgs[0].Version != "14.0.3580.5" || len(w) != 2 || !strings.Contains(w[0], "BAD") || !strings.Contains(w[1], "ODD") {
		t.Errorf("got %v, %v", pkgs, w)
	}
}
