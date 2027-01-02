package sbom

import (
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/TITeee/heretix-cli/inventory"
)

// FromCycloneDX converts a heretix-generated CycloneDX BOM back into an
// Inventory. It relies on the heretix:* properties and evidence.occurrences
// GenerateCycloneDX writes, not on general CycloneDX parsing, so it only
// supports BOMs this package produced.
func FromCycloneDX(bom *cdx.BOM) *inventory.Inventory {
	inv := &inventory.Inventory{Version: "1.0"}

	if bom.Metadata != nil {
		if bom.Metadata.Timestamp != "" {
			inv.ScannedAt = bom.Metadata.Timestamp
		}
		if c := bom.Metadata.Component; c != nil {
			inv.Hostname = c.Name
			inv.OS.Name = c.Version
			inv.OS.ID = componentProperty(c, "heretix:os-id")
			inv.OS.VersionID = componentProperty(c, "heretix:os-version-id")
			if c.Type == cdx.ComponentTypeContainer {
				inv.Type = "docker_image"
				inv.ImageDigest = imageDigestFromPURL(c.PackageURL)
				inv.ImagePlatform = componentProperty(c, "heretix:image-platform")
				if base := componentProperty(c, "heretix:newest-base"); base != "" {
					built, _ := time.Parse(time.RFC3339, componentProperty(c, "heretix:newest-base-built"))
					inv.NewestBase = &inventory.NewestBase{Name: base, Built: built, Ecosystem: componentProperty(c, "heretix:newest-base-ecosystem")}
				}
			}
		}
	}

	depsByRef := make(map[string][]string)
	if bom.Dependencies != nil {
		for _, d := range *bom.Dependencies {
			if d.Dependencies != nil {
				depsByRef[d.Ref] = *d.Dependencies
			}
		}
	}

	if bom.Components == nil {
		return inv
	}
	inv.Packages = make([]inventory.Package, 0, len(*bom.Components))
	for _, c := range *bom.Components {
		// The operating-system component describes the target, not a package;
		// inv.OS is restored from metadata.component's heretix properties.
		if c.Type == cdx.ComponentTypeOS {
			continue
		}
		// A package with a dependencies entry, even an empty one, had its
		// dependencies resolved; one without is among the SBOM's unknowns.
		deps, resolved := depsByRef[c.BOMRef]
		p := inventory.Package{
			Version:      c.Version,
			Ecosystem:    componentProperty(&c, "heretix:ecosystem"),
			Source:       componentProperty(&c, "heretix:source"),
			Deps:         deps,
			DepsResolved: resolved,
			// Scope has been written since SBOM generation existed but was
			// never read back, so every "check <sbom.json>" silently discarded
			// what the collectors had worked out — dev-only npm/composer/gradle
			// dependencies as well as non-runtime OS packages.
			SourcePackage: componentProperty(&c, "heretix:source-package"),
			SourceVersion: componentProperty(&c, "heretix:source-version"),
			Category:      componentProperty(&c, "heretix:category"),
			IdentifiedBy:  componentProperty(&c, "heretix:identified-by"),
		}
		if v := componentProperty(&c, "heretix:newest-base-version"); v != "" {
			p.InNewestBase = &inventory.BaseVersion{Version: v, SourceVersion: componentProperty(&c, "heretix:newest-base-source-version")}
		}
		if c.Scope == cdx.ScopeExcluded {
			p.Scope = "excluded"
		}
		if p.Source == "rpm" {
			p.Arch = purlQualifier(c.PackageURL, "arch")
		}
		if c.Properties != nil {
			for _, prop := range *c.Properties {
				switch prop.Name {
				case "heretix:windows-features":
					p.Features = []string{}
					if prop.Value != "" {
						p.Features = strings.Split(prop.Value, ",")
					}
				case "heretix:installed-for":
					p.InstalledFor = append(p.InstalledFor, prop.Value)
				case "heretix:in-use":
					p.InUse = inventory.BoolPtr(prop.Value == "true")
				case "heretix:needs-restart":
					p.NeedsRestart = prop.Value == "true"
				case "heretix:used-by":
					if prop.Value != "" {
						p.UsedBy = strings.Split(prop.Value, ",")
					}
				case "heretix:restart-needed-by":
					if prop.Value != "" {
						p.RestartNeededBy = strings.Split(prop.Value, ",")
					}
				}
			}
		}

		p.Name = c.Name
		switch ecosystemToPURLType[p.Source] {
		case "maven":
			if ns, name, ok := namespacedNameFromPURL(c.PackageURL, "maven"); ok {
				p.Name = ns + ":" + name
			}
		case "wordpress":
			if kind, slug, ok := namespacedNameFromPURL(c.PackageURL, "wordpress"); ok {
				p.Name = kind + ":" + slug
			}
		}

		if direct := componentProperty(&c, "heretix:direct"); direct != "" {
			p.Direct = inventory.BoolPtr(direct == "true")
		}

		if c.Evidence != nil && c.Evidence.Occurrences != nil && len(*c.Evidence.Occurrences) > 0 {
			p.Location = (*c.Evidence.Occurrences)[0].Location
		}

		if p.Category == inventory.CategoryInstalledProgram {
			if c.Supplier != nil {
				p.Supplier = c.Supplier.Name
			}
			inv.Programs = append(inv.Programs, p)
			continue
		}
		inv.Packages = append(inv.Packages, p)
	}
	return inv
}

// componentProperty returns the value of the named property, or "" if absent.
func componentProperty(c *cdx.Component, name string) string {
	if c.Properties == nil {
		return ""
	}
	for _, p := range *c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// purlQualifier returns the named qualifier's value from a PURL built by
// PackagePURL, or "" if absent.
func purlQualifier(purl, key string) string {
	_, query, ok := strings.Cut(purl, "?")
	if !ok {
		return ""
	}
	for _, kv := range strings.Split(query, "&") {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// imageDigestFromPURL extracts the digest from a PURL built by containerPURL,
// i.e. the segment between "@" and the first following "?".
func imageDigestFromPURL(purl string) string {
	at := strings.Index(purl, "@")
	if at == -1 {
		return ""
	}
	rest := purl[at+1:]
	if q := strings.Index(rest, "?"); q != -1 {
		return rest[:q]
	}
	return rest
}

// namespacedNameFromPURL extracts the namespace and name from a
// "pkg:<type>/{namespace}/{name}@{version}" PURL built by PackagePURL: a
// Maven groupId and artifactId, or a WordPress kind and slug.
func namespacedNameFromPURL(purl, purlType string) (namespace, name string, ok bool) {
	prefix := "pkg:" + purlType + "/"
	if !strings.HasPrefix(purl, prefix) {
		return "", "", false
	}
	rest := purl[len(prefix):]
	if at := strings.Index(rest, "@"); at != -1 {
		rest = rest[:at]
	}
	namespace, name, ok = strings.Cut(rest, "/")
	return namespace, name, ok
}
