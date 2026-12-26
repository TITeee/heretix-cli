package collector

import (
	"slices"
	"strings"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

func TestWindowsServerPackage(t *testing.T) {
	server2022 := windowsVersion{
		ProductName: "Windows Server 2022 Standard", InstallationType: "Server",
		Major: 10, Minor: 0, Build: 20348, UBR: 5761, HasUBR: true,
	}

	tests := []struct {
		name        string
		v           windowsVersion
		wantName    string
		wantVersion string
		wantWarning string
	}{
		{
			name:     "desktop experience",
			v:        server2022,
			wantName: "Windows Server 2022", wantVersion: "10.0.20348.5761",
		},
		{
			name: "Server Core is its own MSRC product",
			v: windowsVersion{
				ProductName: "Windows Server 2019 Datacenter", InstallationType: "Server Core",
				Major: 10, Minor: 0, Build: 17763, UBR: 9376, HasUBR: true,
			},
			wantName: "Windows Server 2019 (Server Core installation)", wantVersion: "10.0.17763.9376",
		},
		{
			name: "a UBR above 9999 is kept whole",
			v: windowsVersion{
				ProductName: "Windows Server 2025 Standard", InstallationType: "Server",
				Major: 10, Minor: 0, Build: 26100, UBR: 33650, HasUBR: true,
			},
			wantName: "Windows Server 2025", wantVersion: "10.0.26100.33650",
		},
		{
			// Same build as Server 2019, told apart by InstallationType.
			name: "client Windows is not checked, with a warning",
			v: windowsVersion{
				ProductName: "Windows 10 Enterprise LTSC 2019", InstallationType: "Client",
				Major: 10, Minor: 0, Build: 17763, UBR: 1, HasUBR: true,
			},
			wantWarning: "Windows 10 Enterprise LTSC 2019 (build 17763) is not covered",
		},
		{
			name:        "Nano Server is not checked, with a warning",
			v:           windowsVersion{ProductName: "Windows Server 2016 Datacenter", InstallationType: "Nano Server", Build: 14393, HasUBR: true},
			wantWarning: "is not covered",
		},
		{
			name: "a release heretix-api does not import is reported as itself, with a warning",
			v: windowsVersion{
				ProductName: "Windows Server 2028 Standard", InstallationType: "Server",
				Major: 10, Minor: 0, Build: 29000, UBR: 1, HasUBR: true,
			},
			wantName: "Windows Server 2028", wantVersion: "10.0.29000.1",
			wantWarning: "only those of Windows Server 2016, 2019, 2022 and 2025 are",
		},
		{
			// 23H2 names itself 2022, whose fixes are not its own.
			name: "an annual channel release does not pass for the release it is named after",
			v: windowsVersion{
				ProductName: "Windows Server 2022 Datacenter", InstallationType: "Server Core",
				Major: 10, Minor: 0, Build: 25398, UBR: 1000, HasUBR: true,
			},
			wantName: "Windows Server build 25398 (Server Core installation)", wantVersion: "10.0.25398.1000",
			wantWarning: "(build 25398) is not covered",
		},
		{
			// Its registry has no CurrentMajorVersionNumber (contrib/winserver2sbom reads such a host).
			name:     "a release before 2016 is versioned by its build",
			v:        windowsVersion{ProductName: "Windows Server 2012 R2 Standard", InstallationType: "Server", Build: 9600, UBR: 22000, HasUBR: true},
			wantName: "Windows Server 2012 R2", wantVersion: "9600.22000",
			wantWarning: "is not covered",
		},
		{
			name: "without a UBR every CVE since release would be reported, so it is left out",
			v: windowsVersion{
				ProductName: "Windows Server 2022 Standard", InstallationType: "Server",
				Major: 10, Minor: 0, Build: 20348,
			},
			wantWarning: "update build revision (UBR) could not be read",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, ok, warning := windowsServerPackage(tt.v)
			if tt.wantWarning == "" && warning != "" {
				t.Errorf("unexpected warning %q", warning)
			}
			if tt.wantWarning != "" && !strings.Contains(warning, tt.wantWarning) {
				t.Errorf("warning = %q, want it to mention %q", warning, tt.wantWarning)
			}
			if tt.wantName == "" {
				if ok {
					t.Errorf("got package %+v, want none", p)
				}
				return
			}
			want := inventory.Package{
				Name: tt.wantName, Version: tt.wantVersion, Ecosystem: "advisory",
				Source: "windows-registry", Location: windowsVersionKey,
			}
			if !ok || p.Name != want.Name || p.Version != want.Version || p.Ecosystem != want.Ecosystem ||
				p.Source != want.Source || p.Location != want.Location {
				t.Errorf("got %+v (ok=%v), want %+v", p, ok, want)
			}
		})
	}
}

// The OS package describes the live host, so a scan of a project directory or
// of a container rootfs must not report it.
func TestWindowsCollectorOnlyForTheHostRoot(t *testing.T) {
	c := &WindowsCollector{}
	if pkgs, err := c.Collect(t.TempDir(), false, false); err != nil || len(pkgs) != 0 {
		t.Errorf("project directory: got %v, %v; want nothing", pkgs, err)
	}
	if pkgs, err := c.Collect(t.TempDir(), false, true); err != nil || len(pkgs) != 0 {
		t.Errorf("container rootfs: got %v, %v; want nothing", pkgs, err)
	}
}

// Exchange and SQL Server are judged by their own builds, so a server whose OS
// cannot be judged still reports them.
func TestWindowsHostPackages(t *testing.T) {
	host := func(v windowsVersion) windowsHost {
		return windowsHost{
			version:  func() (windowsVersion, error) { return v, nil },
			features: func() ([]string, error) { return []string{"NetFx4"}, nil },
			dotNet: func() (dotNetFrameworkInstall, error) {
				return dotNetFrameworkInstall{Has35: true, Dir35: `C:\x`, Versions35: []fileVersion{{2, 0, 50727, 9192}}}, nil
			},
			exchange: func() (exchangeInstall, error) {
				return exchangeInstall{Installed: true, Version: fileVersion{15, 2, 1544, 25}, HasVersion: true}, nil
			},
			sqlServer: func() ([]sqlServerInstance, error) {
				return []sqlServerInstance{{Name: "MSSQLSERVER", PatchLevel: "16.0.4335.5"}}, nil
			},
			programs: func() ([]uninstallEntry, []error, error) { return nil, nil, nil },
		}
	}
	server := func(name string, build uint64, hasUBR bool) windowsVersion {
		return windowsVersion{ProductName: name, InstallationType: "Server", Major: 10, Build: build, UBR: 1, HasUBR: hasUBR}
	}
	const dotNet, exchange, sql = "Microsoft .NET Framework 3.5 on Windows Server 2022", "Microsoft Exchange Server", "Microsoft SQL Server"

	for name, tc := range map[string]struct {
		v    windowsVersion
		want []string
	}{
		"covered":                {server("Windows Server 2022 Standard", 20348, true), []string{"Windows Server 2022", dotNet, exchange, sql}},
		"not covered":            {server("Windows Server 2028 Standard", 29000, true), []string{"Windows Server 2028", exchange, sql}},
		"UBR could not be read":  {server("Windows Server 2022 Standard", 20348, false), []string{dotNet, exchange, sql}},
		"a client, nothing read": {windowsVersion{ProductName: "Windows 11 Pro", InstallationType: "Client", Major: 10, Build: 22631}, nil},
	} {
		pkgs, err := host(tc.v).packages(false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, p := range pkgs {
			got = append(got, p.Name)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestParseWindowsFeatures(t *testing.T) {
	// PowerShell's output: one name per line, CRLF, unsorted.
	got := parseWindowsFeatures("NetFx4\r\nDNS-Server-Full-Role\r\n\r\nNetFx4\r\n")
	want := []string{"DNS-Server-Full-Role", "NetFx4"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("parseWindowsFeatures = %#v, want %#v", got, want)
	}
	if got := parseWindowsFeatures(""); got == nil || len(got) != 0 {
		t.Errorf("no output = %#v, want an empty, non-nil list (known to be none)", got)
	}
}

func TestWindowsOSName(t *testing.T) {
	tests := []struct {
		name        string
		productName string
		build       uint64
		want        string
	}{
		{"a server", "Windows Server 2022 Standard", 20348, "Windows Server 2022 Standard (10.0.20348.5761)"},
		{"an evaluation server", "Windows Server 2022 Standard Evaluation", 20348, "Windows Server 2022 Standard Evaluation (10.0.20348.5761)"},
		{"a padded product name", "  Windows Server 2019 Datacenter ", 17763, "Windows Server 2019 Datacenter (10.0.20348.5761)"},
		{"Windows 10", "Windows 10 Pro", 19045, "Windows 10 Pro (10.0.20348.5761)"},
		{"Windows 11 still says Windows 10", "Windows 10 Pro", 22631, "Windows 11 Pro (10.0.20348.5761)"},
		{"a server build past 22000 is not renamed", "Windows Server 2025 Standard", 26100, "Windows Server 2025 Standard (10.0.20348.5761)"},
		{"no product name", "", 20348, "Microsoft Windows 10.0.20348.5761"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := WindowsOSName(tt.productName, tt.build, "10.0.20348.5761"); got != tt.want {
				t.Errorf("WindowsOSName() = %q, want %q", got, tt.want)
			}
		})
	}
}
