package collector

import (
	"errors"
	"fmt"

	"github.com/TITeee/heretix-cli/inventory"
)

// The .NET Framework on a Windows Server, reported per installed release and
// named as heretix-api stores MSRC's products ("Microsoft .NET Framework 4.8.1
// on Windows Server 2025"). MSRC gives the fix of each .NET CVE as the file
// version its update brings, one per runtime: CLR 2.0 for 3.5
// ("2.0.50727.9192") and 4.x ("4.8.9366.0"). A monthly update replaces only
// some of the runtime's files (on a Windows Server 2025 with the December 2026
// update, clr.dll was at 4.8.9366.0 and System.Xml.dll still at 4.8.9363.0), so
// a release is versioned by the highest file version in its runtime directory.
// The registry's Version value ("4.8.09221") names the release, not the
// update, and stays the same.

// fileVersion is a file's version resource: major, minor, build, revision.
type fileVersion [4]uint32

func (v fileVersion) String() string {
	return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
}

func (v fileVersion) less(w fileVersion) bool {
	for i := range v {
		if v[i] != w[i] {
			return v[i] < w[i]
		}
	}
	return false
}

// dotNet4Releases maps the lowest Release value of NDP\v4\Full of each 4.x
// release heretix-api imports to its name, newest first (Microsoft's "How to
// determine which .NET Framework versions are installed").
var dotNet4Releases = []struct {
	min  uint64
	name string
}{
	{533320, "4.8.1"},
	{528040, "4.8"},
	{461808, "4.7.2"},
	{461308, "4.7.1"},
	{460798, "4.7"},
	{394802, "4.6.2"},
}

// dotNet4ReleaseName is the 4.x release a Release value stands for, or "" for
// one older than 4.6.2.
func dotNet4ReleaseName(release uint64) string {
	for _, r := range dotNet4Releases {
		if release >= r.min {
			return r.name
		}
	}
	return ""
}

// highestRuntimeVersion is the highest of versions whose major number is the
// runtime's: 4 for the 4.x runtime, 2 for 3.5's CLR 2.0. Files of other
// products ship in the same directory with their own numbering
// (Microsoft.JScript.dll is 14.8.9366.0), so they are skipped.
func highestRuntimeVersion(versions []fileVersion, major uint32) (fileVersion, bool) {
	var best fileVersion
	found := false
	for _, v := range versions {
		if v[0] == major && (!found || best.less(v)) {
			best, found = v, true
		}
	}
	return best, found
}

// errNoDotNet is a server with no .NET Framework registered, which is nothing that could not be read.
var errNoDotNet = errors.New("no .NET Framework 3.5 or 4.x registration found")

// dotNetFrameworkInstall is what readDotNetFramework reads from the host.
type dotNetFrameworkInstall struct {
	Has4       bool          // NDP\v4\Full exists
	Release4   uint64        // its Release value
	Dir4       string        // the 4.x runtime directory, for Location
	Versions4  []fileVersion // the versions of the DLLs directly in it
	Has35      bool          // NDP\v3.5 Install is 1
	Dir35      string
	Versions35 []fileVersion
}

// dotNetFrameworkPackages builds a package for each .NET release installed on
// a Windows Server release ("2022"). warnings explain a release that is
// installed but left out, so a scan does not look as if it had checked it.
func dotNetFrameworkPackages(osRelease string, in dotNetFrameworkInstall) (pkgs []inventory.Package, unread, warnings []string) {
	add := func(release, dir string, versions []fileVersion, major uint32) {
		name := "Microsoft .NET Framework " + release + " on Windows Server " + osRelease
		v, ok := highestRuntimeVersion(versions, major)
		if !ok {
			unread = append(unread, fmt.Sprintf("%s: no file version could be read in %s, so it is not checked", name, dir))
			return
		}
		pkgs = append(pkgs, inventory.Package{
			Name:      name,
			Version:   v.String(),
			Ecosystem: "advisory",
			Source:    "windows-files",
			Location:  dir,
			Supplier:  "Microsoft Corporation",
		})
	}
	if in.Has35 {
		add("3.5", in.Dir35, in.Versions35, 2)
	}
	if in.Has4 {
		if release := dotNet4ReleaseName(in.Release4); release != "" {
			add(release, in.Dir4, in.Versions4, 4)
		} else {
			warnings = append(warnings, fmt.Sprintf(
				".NET Framework 4.x (Release %d) is older than 4.6.2 and is not checked", in.Release4))
		}
	}
	return pkgs, unread, warnings
}
