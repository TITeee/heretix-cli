package collector

import (
	"fmt"
	"regexp"

	"github.com/TITeee/heretix-cli/inventory"
)

// SQL Server database engine instances on a Windows Server, reported as the one
// product heretix-api stores MSRC's products under ("Microsoft SQL Server"),
// with each instance's full build ("16.0.4335.5"). The build tells which release
// it is (16 is 2022) and, by its third number, whether the instance is on the
// security-only track (GDR) or the cumulative updates; heretix-api judges it by
// the fix of its own track. It is the PatchLevel of the instance's setup key,
// which the engine's own updates keep current.

// sqlServerInstance is one instance readSQLServer finds on the host.
type sqlServerInstance struct {
	Name       string // "MSSQLSERVER" for the default instance
	Dir        string // its install directory, for Location
	PatchLevel string // its Setup\PatchLevel, "16.0.4335.5"
}

var sqlServerBuild = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

// sqlServerPackages builds a package for each SQL Server instance. warnings
// explain an instance that is left out, so a scan does not look as if it had
// checked it.
func sqlServerPackages(instances []sqlServerInstance) (pkgs []inventory.Package, warnings []string) {
	for _, in := range instances {
		if !sqlServerBuild.MatchString(in.PatchLevel) {
			warnings = append(warnings, fmt.Sprintf(
				"Microsoft SQL Server instance %s: its build could not be read (PatchLevel %q), so it is not checked", in.Name, in.PatchLevel))
			continue
		}
		pkgs = append(pkgs, inventory.Package{
			Name:      "Microsoft SQL Server",
			Version:   in.PatchLevel,
			Ecosystem: "advisory",
			Source:    "windows-registry",
			Location:  in.Dir,
			Supplier:  "Microsoft Corporation",
		})
	}
	return pkgs, warnings
}
