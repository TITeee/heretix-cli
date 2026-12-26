//go:build windows

package collector

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// readWindowsFeatures lists the optional features installed on the host
// (Win32_OptionalFeature with InstallState 1), by their language-neutral
// DISM names ("DNS-Server-Full-Role"). heretix-api names the features a role's
// CVEs need in the same terms. Win32_ServerFeature would be shorter, but its
// names are localized.
func readWindowsFeatures() ([]string, error) {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-CimInstance -ClassName Win32_OptionalFeature -Filter 'InstallState=1' | ForEach-Object Name").Output()
	if err != nil {
		return nil, err
	}
	return parseWindowsFeatures(string(out)), nil
}

// readWindowsVersion reads the release and build of the running Windows from
// the registry. The 64-bit view is asked for explicitly so that a 32-bit
// build of heretix reads the same key.
func readWindowsVersion() (windowsVersion, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return windowsVersion{}, err
	}
	defer k.Close()

	var v windowsVersion
	v.ProductName, _, _ = k.GetStringValue("ProductName")
	v.InstallationType, _, _ = k.GetStringValue("InstallationType")

	build, _, err := k.GetStringValue("CurrentBuild")
	if err != nil {
		return windowsVersion{}, err
	}
	if v.Build, err = strconv.ParseUint(build, 10, 64); err != nil {
		return windowsVersion{}, errors.New("CurrentBuild is not a number: " + build)
	}

	// CurrentMajorVersionNumber exists from Windows 10 / Server 2016, the
	// oldest release this program runs on.
	v.Major, _, _ = k.GetIntegerValue("CurrentMajorVersionNumber")
	v.Minor, _, _ = k.GetIntegerValue("CurrentMinorVersionNumber")

	if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
		v.UBR, v.HasUBR = ubr, true
	}
	return v, nil
}

// readDotNetFramework reads which .NET Framework releases are installed (the
// NDP keys) and the file versions of the DLLs in each runtime's directory.
// Windows Server 2016 and later are 64-bit only, so Framework64 holds them.
func readDotNetFramework() (dotNetFrameworkInstall, error) {
	const ndp = `SOFTWARE\Microsoft\NET Framework Setup\NDP`
	var in dotNetFrameworkInstall
	root := filepath.Join(os.Getenv("WINDIR"), "Microsoft.NET", "Framework64")

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, ndp+`\v4\Full`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		if release, _, err := k.GetIntegerValue("Release"); err == nil {
			in.Has4, in.Release4 = true, release
			in.Dir4 = filepath.Join(root, "v4.0.30319")
			in.Versions4 = dllVersions(in.Dir4)
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, ndp+`\v3.5`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		if install, _, err := k.GetIntegerValue("Install"); err == nil && install == 1 {
			in.Has35 = true
			in.Dir35 = filepath.Join(root, "v2.0.50727")
			in.Versions35 = dllVersions(in.Dir35)
		}
		k.Close()
	}
	if !in.Has4 && !in.Has35 {
		return in, errors.New("no .NET Framework 3.5 or 4.x registration found")
	}
	return in, nil
}

// readExchange reads whether Exchange Server is installed (its setup key) and
// the file version of ExSetup.exe, which carries the build.
func readExchange() (exchangeInstall, error) {
	var in exchangeInstall
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\ExchangeServer\v15\Setup`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		// No such key is a server without Exchange, not an error.
		return in, nil
	}
	defer k.Close()
	in.Installed = true
	dir, _, err := k.GetStringValue("MsiInstallPath")
	if err != nil || dir == "" {
		dir = filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Exchange Server", "V15")
	}
	in.Dir = dir
	in.Version, in.HasVersion = readFileVersion(filepath.Join(dir, "Bin", "ExSetup.exe"))
	return in, nil
}

// readSQLServer reads the SQL Server database engine instances: the names of
// "Instance Names\SQL" give each instance's setup key ("MSSQL16.MSSQLSERVER"),
// and its Setup key the build (PatchLevel) and the install directory. A server
// without SQL Server has no such key, which is not an error.
func readSQLServer() ([]sqlServerInstance, error) {
	const root = `SOFTWARE\Microsoft\Microsoft SQL Server`
	names, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\Instance Names\SQL`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, nil
	}
	defer names.Close()
	// Value names are the instance names, their data the key ("MSSQL16.MSSQLSERVER").
	valueNames, err := names.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	var instances []sqlServerInstance
	for _, name := range valueNames {
		id, _, err := names.GetStringValue(name)
		if err != nil || id == "" {
			continue
		}
		in := sqlServerInstance{Name: name}
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+id+`\Setup`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			in.PatchLevel, _, _ = k.GetStringValue("PatchLevel")
			in.Dir, _, _ = k.GetStringValue("SQLPath")
			k.Close()
		}
		instances = append(instances, in)
	}
	return instances, nil
}

// readUninstallEntries reads what installers registered: for all users, from
// the 64-bit and the 32-bit view of the registry, and for each user with a
// profile (windows_profiles_windows.go). unread names the profiles that could
// not be read.
func readUninstallEntries() (entries []uninstallEntry, unread []error, err error) {
	const path = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	var firstErr error
	read := 0
	for _, view := range []struct {
		access uint32
		shown  string
	}{
		{registry.WOW64_64KEY, `HKLM\` + path},
		{registry.WOW64_32KEY, `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	} {
		more, err := readUninstallView(registry.LOCAL_MACHINE, path, view.access, view.shown)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		read++
		for i := range more {
			more[i].InstalledFor = allUsers
		}
		entries = append(entries, more...)
	}
	if read == 0 {
		return nil, nil, firstErr
	}
	perUser, unread := readUserUninstallEntries()
	return append(entries, perUser...), unread, nil
}

func readUninstallView(parent registry.Key, path string, access uint32, shown string) ([]uninstallEntry, error) {
	root, err := registry.OpenKey(parent, path, registry.ENUMERATE_SUB_KEYS|access)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var entries []uninstallEntry
	for _, name := range names {
		k, err := registry.OpenKey(root, name, registry.QUERY_VALUE|access)
		if err != nil {
			continue
		}
		e := uninstallEntry{Key: shown + `\` + name}
		e.DisplayName, _, _ = k.GetStringValue("DisplayName")
		e.DisplayVersion, _, _ = k.GetStringValue("DisplayVersion")
		e.Publisher, _, _ = k.GetStringValue("Publisher")
		e.ParentKeyName, _, _ = k.GetStringValue("ParentKeyName")
		e.ReleaseType, _, _ = k.GetStringValue("ReleaseType")
		if hidden, _, err := k.GetIntegerValue("SystemComponent"); err == nil {
			e.SystemComponent = hidden == 1
		}
		k.Close()
		entries = append(entries, e)
	}
	return entries, nil
}

// dllVersions reads the file version resource of each DLL directly in dir.
// A file without one is skipped.
func dllVersions(dir string) []fileVersion {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var versions []fileVersion
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".dll") {
			continue
		}
		if v, ok := readFileVersion(filepath.Join(dir, e.Name())); ok {
			versions = append(versions, v)
		}
	}
	return versions
}

func readFileVersion(path string) (fileVersion, bool) {
	var zero windows.Handle
	size, err := windows.GetFileVersionInfoSize(path, &zero)
	if err != nil || size == 0 {
		return fileVersion{}, false
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return fileVersion{}, false
	}
	var fixed *windows.VS_FIXEDFILEINFO
	n := uint32(unsafe.Sizeof(*fixed))
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n); err != nil || fixed == nil {
		return fileVersion{}, false
	}
	return fileVersion{
		fixed.FileVersionMS >> 16, fixed.FileVersionMS & 0xffff,
		fixed.FileVersionLS >> 16, fixed.FileVersionLS & 0xffff,
	}, true
}
