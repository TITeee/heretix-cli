package remediate

import "testing"

func TestIsSafeToken(t *testing.T) {
	for _, ok := range []string{"a", "libssl3", "g++", "libstdc++6", "openssl-libs", "1:3.0.7-24.el9", "3.0.11-1~deb12u2"} {
		if !IsSafeToken(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-rf", "gzip-", "-", "a b", "a;b", "$(x)", "a\n"} {
		if IsSafeToken(bad) {
			t.Errorf("%q taken", bad)
		}
	}
}
