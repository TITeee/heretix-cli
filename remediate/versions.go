package remediate

import (
	"regexp"
	"strconv"
	"strings"
)

// CompareRPM compares two RPM versions, "[epoch:]version[-release]", the way rpm does: epoch as a
// number (none is 0), then version, then release, each by rpmvercmp. It returns -1, 0 or 1.
func CompareRPM(a, b string) int {
	ea, va, ra := splitEVR(a)
	eb, vb, rb := splitEVR(b)
	if ea != eb {
		if ea > eb {
			return 1
		}
		return -1
	}
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	return rpmvercmp(ra, rb)
}

// A module build's release: "65.module+el8.10.0+25622+223086c1.15" is the separator, the point
// release, the vendor's build counter with the hash of the module's source, and a rebuild number.
var moduleRelease = regexp.MustCompile(`\.module([_+])(el[0-9.]+)(?:\.[a-z])?\+[0-9]+\+[0-9a-f]+((?:\.[0-9]+)*)(?:\.[a-z]+)?$`)

// CompareRPMFix is CompareRPM for a version of this host's repositories (or one installed from
// them) and a fix the plan names. AlmaLinux writes a module build "module_el8.10.0+4430+d99a02bd.15"
// and Red Hat "module+el8.10.0+25622+223086c1.15". A fix only Red Hat's advisory names carries Red
// Hat's build counter, which AlmaLinux's never reaches, so when the two are written differently the
// counter and the hash are left out. Two builds of one vendor are compared whole.
func CompareRPMFix(have, fix string) int {
	h, f := moduleRelease.FindStringSubmatchIndex(have), moduleRelease.FindStringSubmatchIndex(fix)
	if h == nil || f == nil || have[h[2]:h[3]] == fix[f[2]:f[3]] {
		return CompareRPM(have, fix)
	}
	bare := func(v string, m []int) string { return v[:m[0]] + ".module." + v[m[4]:m[5]] + v[m[6]:m[7]] }
	return CompareRPM(bare(have, h), bare(fix, f))
}

// splitEVR splits "[epoch:]version[-release]"; the release is what follows the last hyphen.
func splitEVR(s string) (epoch int, version, release string) {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		if n, err := strconv.Atoi(s[:i]); err == nil {
			epoch = n
			s = s[i+1:]
		}
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// rpmvercmp is rpm's version segment comparison (rpmio/rpmvercmp.c): separators are skipped, digit
// runs compare as numbers, letter runs as text, a digit run is newer than a letter run, "~" sorts
// before everything (even the end), "^" after the end but before anything else.
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	one, two := a, b
	for one != "" || two != "" {
		for one != "" && !isAlnum(one[0]) && one[0] != '~' && one[0] != '^' {
			one = one[1:]
		}
		for two != "" && !isAlnum(two[0]) && two[0] != '~' && two[0] != '^' {
			two = two[1:]
		}
		// "~": a pre-release, older than the same version without it.
		if strings.HasPrefix(one, "~") || strings.HasPrefix(two, "~") {
			if !strings.HasPrefix(one, "~") {
				return 1
			}
			if !strings.HasPrefix(two, "~") {
				return -1
			}
			one, two = one[1:], two[1:]
			continue
		}
		// "^": newer than the end of the string, older than any further segment.
		if strings.HasPrefix(one, "^") || strings.HasPrefix(two, "^") {
			if one == "" {
				return -1
			}
			if two == "" {
				return 1
			}
			if !strings.HasPrefix(one, "^") {
				return 1
			}
			if !strings.HasPrefix(two, "^") {
				return -1
			}
			one, two = one[1:], two[1:]
			continue
		}
		if one == "" || two == "" {
			break
		}
		numeric := isDigit(one[0])
		i, j := 0, 0
		if numeric {
			for i < len(one) && isDigit(one[i]) {
				i++
			}
			for j < len(two) && isDigit(two[j]) {
				j++
			}
		} else {
			for i < len(one) && isAlpha(one[i]) {
				i++
			}
			for j < len(two) && isAlpha(two[j]) {
				j++
			}
		}
		segA, segB := one[:i], two[:j]
		if segB == "" { // the other string has a segment of the other kind here
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			segA, segB = strings.TrimLeft(segA, "0"), strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				if len(segA) > len(segB) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(segA, segB); c != 0 {
			return c
		}
		one, two = one[i:], two[j:]
	}
	switch {
	case one == "" && two == "":
		return 0
	case one != "":
		return 1
	default:
		return -1
	}
}

// CompareDpkg compares two Debian versions, "[epoch:]upstream[-revision]", the way dpkg does. It
// returns -1, 0 or 1.
func CompareDpkg(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	if ea != eb {
		if ea > eb {
			return 1
		}
		return -1
	}
	if c := dpkgVerRev(ua, ub); c != 0 {
		return c
	}
	return dpkgVerRev(ra, rb)
}

func splitDeb(s string) (epoch int, upstream, revision string) {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		if n, err := strconv.Atoi(s[:i]); err == nil {
			epoch = n
			s = s[i+1:]
		}
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

// dpkgOrder is dpkg's order(): digits are 0 (read apart), letters themselves, "~" before the end of
// the string, everything else after the letters.
func dpkgOrder(c byte, end bool) int {
	switch {
	case end || isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

func dpkgVerRev(a, b string) int {
	for a != "" || b != "" {
		firstDiff := 0
		for (a != "" && !isDigit(a[0])) || (b != "" && !isDigit(b[0])) {
			ac, bc := 0, 0
			if a != "" {
				ac = dpkgOrder(a[0], false)
			}
			if b != "" {
				bc = dpkgOrder(b[0], false)
			}
			if ac != bc {
				if ac > bc {
					return 1
				}
				return -1
			}
			if a != "" {
				a = a[1:]
			}
			if b != "" {
				b = b[1:]
			}
		}
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		for a != "" && b != "" && isDigit(a[0]) && isDigit(b[0]) {
			if firstDiff == 0 {
				firstDiff = int(a[0]) - int(b[0])
			}
			a, b = a[1:], b[1:]
		}
		if a != "" && isDigit(a[0]) {
			return 1
		}
		if b != "" && isDigit(b[0]) {
			return -1
		}
		if firstDiff != 0 {
			if firstDiff > 0 {
				return 1
			}
			return -1
		}
	}
	return 0
}
