package inventory

import (
	"strings"
	"time"
)

// NewestBase is the newest build of the image an image is built on: what a rebuild would start from.
type NewestBase struct {
	Name  string    // "node:22-slim"
	Built time.Time // zero when the image does not say
	// Ecosystem is that of its OS packages ("Alpine:v3.25"), which can be a later release than the
	// image's own. Empty when it has none.
	Ecosystem string
}

// BaseVersion is a package's version in the newest base.
type BaseVersion struct {
	Version       string
	SourceVersion string // as Package.SourceVersion
}

// osPackageSources are the package databases of Linux distributions.
var osPackageSources = map[string]bool{"rpm": true, "dpkg": true, "apk-db": true}

// copies are the places of every copy of a package, "" for one whose place is not known.
func (p Package) copies() []string {
	if p.places != nil {
		return p.places
	}
	return []string{p.Location}
}

// placeKey names a copy of a package by where it is. The version is left out of the path, which
// Python has in it (site-packages/pip-26.2.1.dist-info).
func placeKey(p Package, place string) string {
	if p.Version != "" {
		place = strings.ReplaceAll(place, p.Version, "*")
	}
	return p.Ecosystem + "\x00" + p.Name + "\x00" + place
}

// SetNewestBase records what the packages of an image are in the newest build of its base.
//
// An OS package is the same one by name. A language package is when it is in the same place: the tar
// inside npm comes with the base, the application's own does not, and one that is in both is not
// cleared by a rebuild. A package the newest base does not have, or has in several versions, is left
// as it is, so nothing is said of it.
func (inv *Inventory) SetNewestBase(base NewestBase, newest []Package) {
	osPackages := map[string]*Package{}
	placed := map[string]*Package{}
	several := map[*Package]bool{}
	put := func(m map[string]*Package, key string, p *Package) {
		if known := m[key]; known == nil {
			m[key] = p
		} else if known.Version != p.Version {
			several[known] = true
		}
	}
	for i := range newest {
		p := &newest[i]
		switch {
		case osPackageSources[p.Source]:
			base.Ecosystem = p.Ecosystem
			put(osPackages, p.Name, p)
		case p.Category != CategoryOSManaged:
			for _, place := range p.copies() {
				if place != "" {
					put(placed, placeKey(*p, place), p)
				}
			}
		}
	}

	for i := range inv.Packages {
		p := &inv.Packages[i]
		if p.Scope == "excluded" {
			continue
		}
		var found *Package
		if osPackageSources[p.Source] {
			found = osPackages[p.Name]
		} else {
			for n, place := range p.copies() {
				there := placed[placeKey(*p, place)]
				if there == nil || (n > 0 && there.Version != found.Version) {
					found = nil
					break
				}
				found = there
			}
		}
		if found == nil || several[found] || (found.Version == p.Version && found.Ecosystem == p.Ecosystem) {
			continue
		}
		p.InNewestBase = &BaseVersion{Version: found.Version, SourceVersion: found.SourceVersion}
	}
	inv.NewestBase = &base
}
