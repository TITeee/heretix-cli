package collector

import (
	"bufio"
	"log"
	"path/filepath"
	"strings"

	"github.com/TITeee/heretix-cli/safefile"
)

// An OS package from outside the distributor (docker-ce from Docker's own
// repository, jenkins, a package from EPEL) is in none of the distributor's
// advisories, so nothing answers for the language packages inside it. This file
// tells such packages from the distributor's own, by the publisher the package
// database records. The publisher is what the package says of itself: one that
// claims to be the distributor's is treated as the distributor's. When the
// publisher is missing or unreadable, or the OS is not one listed here, the
// package counts as the distributor's.

// rpmDistributorOS are the os-release IDs whose packages' Vendor is known.
var rpmDistributorOS = map[string]bool{
	"almalinux": true, "rocky": true, "rhel": true, "centos": true, "ol": true,
}

// rpmDistributors are the Vendor tags of the distributors' packages, in lower
// case. They are one list for every OS, as a host converted from one of these
// to another keeps some packages of the first. CloudLinux built some of the
// packages AlmaLinux 8 ships. "Fedora Project", the Vendor of EPEL, is left
// out: its advisories are not among the data heretix-api checks.
var rpmDistributors = map[string]bool{
	"almalinux":                            true,
	"cloudlinux":                           true,
	"rocky enterprise software foundation": true,
	"red hat, inc.":                        true,
	"centos":                               true,
	"oracle america":                       true,
}

// rpmFromOutside reports whether an rpm's Vendor names somebody other than the
// distributor.
func rpmFromOutside(osID, vendor string) bool {
	vendor = strings.ToLower(strings.TrimSpace(vendor))
	if !rpmDistributorOS[osID] || vendor == "" || vendor == "(none)" {
		return false
	}
	return !rpmDistributors[vendor]
}

// dpkgDistributorDomains are the mail domains of Debian's and Ubuntu's
// maintainers. A dpkg package has no vendor field; its maintainer's address is
// the only thing in the database that says who publishes it.
var dpkgDistributorDomains = []string{"debian.org", "debian.net", "ubuntu.com", "canonical.com"}

// dpkgFromOutside reports whether a dpkg package's Maintainer ("Docker
// <support@docker.com>") has an address outside the distributor's domains. Some
// Debian maintainers use a personal address and are taken for outsiders; see
// sharedDistPackages for the case where that would matter.
func dpkgFromOutside(osID, maintainer string) bool {
	if osID != "debian" && osID != "ubuntu" {
		return false
	}
	domain := maintainerDomain(maintainer)
	if domain == "" {
		return false
	}
	for _, d := range dpkgDistributorDomains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return false
		}
	}
	return true
}

// maintainerDomain returns the domain of the address in "Name <user@domain>",
// in lower case, or "" when there is no such address.
func maintainerDomain(maintainer string) string {
	open := strings.LastIndexByte(maintainer, '<')
	if open < 0 {
		return ""
	}
	addr, _, ok := strings.Cut(maintainer[open+1:], ">")
	if !ok {
		return ""
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr[at+1:]))
}

// sharedDistPackages reports whether a path is in the directory Debian's own
// python3-* packages share. Its files stay the distributor's whoever maintains
// the package: that is where the packages of Debian maintainers with a personal
// address would otherwise be reported at their upstream version, while software
// from outside keeps its Python code in a directory of its own.
func sharedDistPackages(path string) bool {
	return strings.HasPrefix(path, "/usr/lib/python3/dist-packages/")
}

// dpkgOutsidePackages returns the ownerKeys of the dpkg packages from outside
// the distributor. A name listed more than once (one per architecture) is
// outside only when every record of it is.
func dpkgOutsidePackages(scanPath string, verbose bool) map[string]bool {
	outside := map[string]bool{}
	osID, _ := parseOSRelease(scanPath)
	if osID != "debian" && osID != "ubuntu" {
		return outside
	}
	f, err := safefile.Open(filepath.Join(scanPath, "var", "lib", "dpkg", "status"))
	if err != nil {
		return outside
	}
	defer f.Close()

	var name, maintainer string
	flush := func() {
		if name != "" {
			key := ownerKey("dpkg", name, "")
			prev, seen := outside[key]
			outside[key] = dpkgFromOutside(osID, maintainer) && (!seen || prev)
		}
		name, maintainer = "", ""
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
		} else if v, ok := strings.CutPrefix(line, "Package: "); ok {
			name = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Maintainer: "); ok {
			maintainer = v
		}
	}
	flush()
	if err := scanner.Err(); err != nil && verbose {
		log.Printf("[ownership] read dpkg status: %v", err)
	}
	return outside
}
