package remediate

import "testing"

// Cases from rpm's own test suite (tests/rpmvercmp.at), the part this uses.
func TestRPMVerCmp(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "2.0", -1}, {"2.0", "1.0", 1},
		{"2.0.1", "2.0", 1}, {"2.0", "2.0.1", -1}, {"2.0.1a", "2.0.1", 1}, {"2.0.1", "2.0.1a", -1},
		{"5.5p1", "5.5p2", -1}, {"5.5p10", "5.5p1", 1}, {"5.5p1", "5.5p10", -1},
		{"10xyz", "10.1xyz", -1}, {"xyz10", "xyz10.1", -1}, {"xyz.4", "8", -1}, {"8", "xyz.4", 1},
		{"5.5p2", "5.6p1", -1}, {"6.0.rc1", "6.0", 1}, {"6.0", "6.0.rc1", -1},
		{"10b2", "10a1", 1}, {"1.0aa", "1.0a", 1},
		{"10.0001", "10.1", 0}, {"10.0001", "10.0039", -1}, {"4.999.9", "5.0", -1},
		{"2_0", "2.0", 0}, {"a+", "a_", 0}, {"+a", "_a", 0},
		{"1.0~rc1", "1.0", -1}, {"1.0", "1.0~rc1", 1}, {"1.0~rc1", "1.0~rc2", -1},
		{"1.0~rc1~git123", "1.0~rc1", -1},
		{"1.0^", "1.0", 1}, {"1.0", "1.0^", -1}, {"1.0^git1", "1.0^git2", -1}, {"1.0^git1", "1.01", -1},
		{"1.0^20160102", "1.0^20160101^git1", 1},
	}
	for _, c := range cases {
		if got := rpmvercmp(c.a, c.b); got != c.want {
			t.Errorf("rpmvercmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCompareRPM(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		// The epoch counts first, and none is 0.
		{"1:1.0-1", "2.0-1", 1}, {"0:1.0-1", "1.0-1", 0}, {"1.0-1", "1.0-2", -1},
		// Real fixes: RHEL, AlmaLinux.
		{"8.7p1-38.el9", "8.7p1-45.el9", -1}, {"1:3.2.2-6.el9_5.1", "1:3.2.2-6.el9_5", 1},
		{"4.18.0-553.190.1.el8_10", "4.18.0-553.197.1.el8_10", -1},
		{"0:2.28-251.el8_10.53", "2.28-251.el8_10.55", -1},
		// A module build compared with a plain one by release text.
		{"1.07-395.el8", "1.07-396.module+el8.10.0+21354+3ad137bb", -1},
	}
	for _, c := range cases {
		if got := CompareRPM(c.a, c.b); got != c.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// Cases from dpkg's test suite (t/dpkg-version.c) and the Debian policy examples.
func TestCompareDpkg(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "1.1", -1}, {"1.1", "1.0", 1},
		{"1.0-1", "1.0-2", -1}, {"1:1.0", "2.0", 1}, {"0:1.0", "1.0", 0},
		{"1.0~rc1", "1.0", -1}, {"1.0", "1.0~rc1", 1}, {"1.0~~", "1.0~", -1}, {"1.0~", "1.0", -1},
		{"1.0a", "1.0", 1}, {"1.0+b1", "1.0", 1}, {"1.0", "1.0+b1", -1},
		{"1.2.3", "1.2.10", -1}, {"1.002", "1.2", 0},
		// Real fixes: Debian, Ubuntu.
		{"3.0.11-1~deb12u2", "3.0.15-1~deb12u1", -1}, {"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", -1},
		{"1.9.15p5-3ubuntu5", "1.9.15p5-3ubuntu5.24.04.1", -1}, {"1:2.41-5", "2.41-6", 1},
		{"6.12.74-2", "6.12.121-1", -1}, {"3.5.5-1~deb13u1", "3.5.5-1~deb13u1+b1", -1},
	}
	for _, c := range cases {
		if got := CompareDpkg(c.a, c.b); got != c.want {
			t.Errorf("CompareDpkg(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		// The order is a total one: swapping the arguments flips the answer.
		if got := CompareDpkg(c.b, c.a); got != -c.want {
			t.Errorf("CompareDpkg(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}
