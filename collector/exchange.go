package collector

import (
	"fmt"

	"github.com/TITeee/heretix-cli/inventory"
)

// Exchange Server on a Windows Server, reported as the one product heretix-api
// stores MSRC's per-cumulative-update products under ("Microsoft Exchange
// Server"), with its full build ("15.2.1544.25"). The build's third number
// names the cumulative update and each security update raises the fourth, so
// the api bounds a server by the fix of its own update. The build is the file
// version of ExSetup.exe: the AdminDisplayVersion Exchange reports about
// itself can lag behind an update.

// exchangeInstall is what readExchange finds on the host.
type exchangeInstall struct {
	Installed  bool        // the Exchange setup registration exists
	Dir        string      // its install directory, for Location
	Version    fileVersion // ExSetup.exe's file version
	HasVersion bool        // the version could be read
}

// exchangePackage builds the package for an installed Exchange Server. warning
// explains an installation that is left out, so a scan does not look as if it
// had checked it.
func exchangePackage(in exchangeInstall) (pkgs []inventory.Package, warning string) {
	if !in.Installed {
		return nil, ""
	}
	if !in.HasVersion {
		return nil, fmt.Sprintf("Microsoft Exchange Server: ExSetup.exe's version could not be read in %s, so it is not checked", in.Dir)
	}
	// Exchange 2013 and later are 15.x; heretix-api has no builds of another series.
	if in.Version[0] != 15 {
		return nil, fmt.Sprintf("Microsoft Exchange Server %s is not a build heretix-api knows, so it is not checked", in.Version)
	}
	return []inventory.Package{{
		Name:      "Microsoft Exchange Server",
		Version:   in.Version.String(),
		Ecosystem: "advisory",
		Source:    "windows-files",
		Location:  in.Dir,
		Supplier:  "Microsoft Corporation",
	}}, ""
}
