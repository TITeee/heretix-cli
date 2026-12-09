package collector

import (
	"path/filepath"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

// Trimmed from a published ASP.NET Core 8 app (dotnet publish).
const appDepsJSON = `{
  "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0", "signature": ""},
  "targets": {
    ".NETCoreApp,Version=v8.0": {
      "DemoApi/1.0.0": {
        "dependencies": {"Newtonsoft.Json": "12.0.1", "Swashbuckle.AspNetCore": "6.6.2", "Shared.Lib": "1.0.0"},
        "runtime": {"DemoApi.dll": {}}
      },
      "Newtonsoft.Json/12.0.1": {"runtime": {"lib/netstandard2.0/Newtonsoft.Json.dll": {}}},
      "Swashbuckle.AspNetCore/6.6.2": {
        "dependencies": {"Swashbuckle.AspNetCore.Swagger": "6.6.2"}
      },
      "Swashbuckle.AspNetCore.Swagger/6.6.2": {},
      "Shared.Lib/1.0.0": {"runtime": {"Shared.Lib.dll": {}}}
    }
  },
  "libraries": {
    "DemoApi/1.0.0": {"type": "project", "serviceable": false, "sha512": ""},
    "Newtonsoft.Json/12.0.1": {"type": "package", "serviceable": true, "sha512": "sha512-jlapZ0R4bL0j1H7+NHaT0d1E/U7ekZ9CRQWOXkEPI6dQsH3DLy9EgqVyNXNPa+wfnyZRdg7v1Fo7TKVoh+DQEg=="},
    "Swashbuckle.AspNetCore/6.6.2": {"type": "package", "serviceable": true, "sha512": ""},
    "Swashbuckle.AspNetCore.Swagger/6.6.2": {"type": "package", "serviceable": true, "sha512": ""},
    "Shared.Lib/1.0.0": {"type": "project", "serviceable": false, "sha512": ""}
  }
}`

// The shared framework's own file, as dotnet installs it under shared/Microsoft.NETCore.App/<version>/.
const sharedFrameworkDepsJSON = `{
  "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0/linux-x64", "signature": ""},
  "targets": {".NETCoreApp,Version=v8.0/linux-x64": {"Microsoft.NETCore.App.Runtime.linux-x64/8.0.11": {"runtime": {}}}},
  "libraries": {"Microsoft.NETCore.App.Runtime.linux-x64/8.0.11": {"type": "package", "serviceable": true, "sha512": ""}}
}`

// A self-contained app carries the runtime as a runtime pack.
const selfContainedDepsJSON = `{
  "targets": {".NETCoreApp,Version=v8.0/linux-x64": {
    "Tool/1.0.0": {"dependencies": {"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64": "8.0.10"}},
    "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.10": {"runtime": {}}
  }},
  "libraries": {
    "Tool/1.0.0": {"type": "project", "serviceable": false, "sha512": ""},
    "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.10": {"type": "runtimepack", "serviceable": false, "sha512": ""}
  }
}`

const nugetLockJSON = `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {"type": "Direct", "requested": "[12.0.1, )", "resolved": "12.0.1", "contentHash": "pBR3wCgYWZGiaZDYP+HHYnalVnPJlpP1q55qvVb+adrDHmFMDc1NAKio61xTwftK3Pw5h7TZJPJEEVMd6ty8rg=="},
      "Swashbuckle.AspNetCore": {"type": "Direct", "requested": "[6.6.2, )", "resolved": "6.6.2", "dependencies": {"Swashbuckle.AspNetCore.Swagger": "6.6.2"}},
      "Swashbuckle.AspNetCore.Swagger": {"type": "Transitive", "resolved": "6.6.2"},
      "Shared.Lib": {"type": "Project", "dependencies": {"Newtonsoft.Json": "[12.0.1, )"}}
    }
  }
}`

func nugetByName(t *testing.T, pkgs []inventory.Package) map[string]inventory.Package {
	t.Helper()
	m := map[string]inventory.Package{}
	for _, p := range pkgs {
		m[p.Name] = p
	}
	return m
}

func TestParseDepsJSONReportsPackagesNotProjects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "DemoApi.deps.json")
	writeFile(t, path, appDepsJSON)
	pkgs, err := parseDepsJSON(path)
	if err != nil {
		t.Fatal(err)
	}
	got := nugetByName(t, pkgs)
	if len(got) != 3 {
		t.Fatalf("got %d packages, want the 3 of type package: %v", len(got), got)
	}
	if _, ok := got["DemoApi"]; ok {
		t.Error("the application itself was reported")
	}
	if _, ok := got["Shared.Lib"]; ok {
		t.Error("a referenced project was reported")
	}

	nj := got["Newtonsoft.Json"]
	if nj.Version != "12.0.1" || nj.Ecosystem != NuGetEcosystem || nj.Source != depsJSONSource {
		t.Errorf("Newtonsoft.Json = %+v", nj)
	}
	if nj.Direct == nil || !*nj.Direct {
		t.Error("Newtonsoft.Json should be direct: the project depends on it")
	}
	if nj.Integrity == "" {
		t.Error("the library's sha512 was not kept")
	}
	sw := got["Swashbuckle.AspNetCore.Swagger"]
	if sw.Direct == nil || *sw.Direct {
		t.Error("Swashbuckle.AspNetCore.Swagger should be indirect")
	}
	if deps := got["Swashbuckle.AspNetCore"].Deps; len(deps) != 1 || deps[0] != "pkg:nuget/Swashbuckle.AspNetCore.Swagger@6.6.2" {
		t.Errorf("Swashbuckle.AspNetCore deps = %v", deps)
	}
}

func TestParseDepsJSONReadsTheRuntime(t *testing.T) {
	dir := t.TempDir()

	shared := filepath.Join(dir, "shared", "Microsoft.NETCore.App.deps.json")
	writeFile(t, shared, sharedFrameworkDepsJSON)
	pkgs, err := parseDepsJSON(shared)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "Microsoft.NETCore.App.Runtime.linux-x64" || pkgs[0].Version != "8.0.11" {
		t.Fatalf("shared framework = %+v", pkgs)
	}
	if pkgs[0].Direct != nil {
		t.Error("a shared framework has no project, so direct is unknown")
	}

	self := filepath.Join(dir, "self", "Tool.deps.json")
	writeFile(t, self, selfContainedDepsJSON)
	pkgs, err = parseDepsJSON(self)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "Microsoft.NETCore.App.Runtime.linux-x64" || pkgs[0].Version != "8.0.10" {
		t.Fatalf("self-contained runtime pack = %+v, want it named without runtimepack.", pkgs)
	}
}

func TestParseNuGetLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packages.lock.json")
	writeFile(t, path, nugetLockJSON)
	pkgs, err := parseNuGetLock(path)
	if err != nil {
		t.Fatal(err)
	}
	got := nugetByName(t, pkgs)
	if len(got) != 3 {
		t.Fatalf("got %v, want 3 packages (the project left out)", got)
	}
	if p := got["Newtonsoft.Json"]; p.Version != "12.0.1" || p.Direct == nil || !*p.Direct || p.Source != nugetLockSource || p.Integrity == "" {
		t.Errorf("Newtonsoft.Json = %+v", p)
	}
	if p := got["Swashbuckle.AspNetCore.Swagger"]; p.Direct == nil || *p.Direct {
		t.Errorf("transitive package marked direct: %+v", p)
	}
	if deps := got["Swashbuckle.AspNetCore"].Deps; len(deps) != 1 || deps[0] != "pkg:nuget/Swashbuckle.AspNetCore.Swagger@6.6.2" {
		t.Errorf("deps = %v, want the resolved version", deps)
	}
}

func TestNuGetCollectorFindsBothFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "app", "DemoApi.deps.json"), appDepsJSON)
	writeFile(t, filepath.Join(root, "src", "packages.lock.json"), nugetLockJSON)
	writeFile(t, filepath.Join(root, "src", "node_modules", "x", "y.deps.json"), appDepsJSON)
	pkgs, err := (&NuGetCollector{}).Collect(root, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 6 {
		t.Errorf("got %d packages, want 3 from each file and none from node_modules", len(pkgs))
	}
}
