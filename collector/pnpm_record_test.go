package collector

import (
	"path/filepath"
	"slices"
	"testing"
)

const pnpmRecordV9 = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.10

packages:

  a@1.0.10:
    resolution: {integrity: sha512-x}

  '@s/b@2.0.0':
    resolution: {integrity: sha512-x}

  peer@1.1.10:
    resolution: {integrity: sha512-x}

  git@https://codeload.example.com/u/git/tar.gz/abc:
    resolution: {tarball: https://codeload.example.com/u/git/tar.gz/abc}
    version: 3.0.0

snapshots:

  a@1.0.10: {}
`

func TestPnpmVirtualStoreSkipsLeftovers(t *testing.T) {
	// Directory in the store: the version its package.json gives.
	installed := map[string][2]string{
		"a@1.0.10":              {"a", "1.0.10"},
		"@s+b@2.0.0_peer@1.0.0": {"@s/b", "2.0.0"},
		"peer@1.1._abcdef":      {"peer", "1.1.10"}, // shortened by pnpm
		"git@https+++codeload.example.com+u+git+tar.gz+abc": {"git", "3.0.0"},
		"registry.example.com+c@4.0.0":                      {"registry.example.com+c", "4.0.0"},
	}
	leftover := map[string][2]string{
		"a@1.0.1":    {"a", "1.0.1"}, // the start of 1.0.10
		"@s+b@1.9.0": {"@s/b", "1.9.0"},
		"gone@5.0.0": {"gone", "5.0.0"},
	}
	v5 := "lockfileVersion: 5.4\n\npackages:\n\n  /a/1.0.10:\n    dev: false\n\n  /@s/b/2.0.0_peer@1.0.0:\n    dev: false\n\n  /peer/1.1.10_abcdef:\n    dev: false\n"
	v6 := "lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.10:\n    dev: false\n\n  /@s/b@2.0.0(peer@1.0.0):\n    dev: false\n\n  /peer@1.1.10(x@1.0.0):\n    dev: false\n"
	cut := pnpmRecordV9[:len(pnpmRecordV9)-len("  peer@1.1.10:")-300]

	for name, tt := range map[string]struct {
		record string
		all    bool // the leftovers too, as nothing says which they are
	}{
		"v9":                     {pnpmRecordV9, false},
		"v6":                     {v6, false},
		"v5":                     {v5, false},
		"no record":              {"-", true},
		"empty record":           {"", true},
		"cut short":              {cut, true},
		"not a record":           {"\x00\x01{]", true},
		"record with no package": {"lockfileVersion: '9.0'\n\npackages:\n\nsnapshots:\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{"app/package.json": `{"name":"app"}`}
			var want []string
			add := func(entries map[string][2]string, wanted bool) {
				for dir, p := range entries {
					files["app/node_modules/.pnpm/"+dir+"/node_modules/"+p[0]+"/package.json"] = manifest(p[0], p[1])
					if wanted {
						want = append(want, p[0]+"@"+p[1])
					}
				}
			}
			add(installed, true)
			add(leftover, tt.all)
			if tt.record != "-" {
				files["app/node_modules/.pnpm/lock.yaml"] = tt.record
			}
			// Its package.json cannot be read: kept, under the version of its directory.
			files["app/node_modules/.pnpm/broken@1.0.0/node_modules/broken/package.json"] = "{"
			want = append(want, "broken@1.0.0")
			writeTree(t, root, files)

			pkgs, err := parsePnpmVirtualStore(filepath.Join(root, "app", "node_modules", ".pnpm"), false)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range pkgs {
				got = append(got, p.Name+"@"+p.Version)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("got  %q\nwant %q", got, want)
			}
		})
	}
}

// A pnpm-lock.yaml newer than what is installed does not hide the old version.
func TestPnpmNotYetInstalledUpdateIsStillReported(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"pnpm-lock.yaml":                                          "lockfileVersion: '9.0'\n\npackages:\n\n  a@2.0.0:\n    resolution: {integrity: sha512-x}\n\nsnapshots:\n\n  a@2.0.0: {}\n",
		"node_modules/.pnpm/lock.yaml":                            pnpmRecordV9,
		"node_modules/.pnpm/a@1.0.10/node_modules/a/package.json": manifest("a", "1.0.10"),
	})
	expectNPM(t, root, "a@1.0.10", "a@2.0.0")
}
