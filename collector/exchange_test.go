package collector

import (
	"strings"
	"testing"
)

func TestExchangePackage(t *testing.T) {
	dir := `C:\Program Files\Microsoft\Exchange Server\V15`
	pkgs, warning := exchangePackage(exchangeInstall{Installed: true, Dir: dir, Version: fileVersion{15, 2, 1544, 25}, HasVersion: true})
	if warning != "" || len(pkgs) != 1 {
		t.Fatalf("got %v, %q", pkgs, warning)
	}
	p := pkgs[0]
	if p.Name != "Microsoft Exchange Server" || p.Version != "15.2.1544.25" || p.Ecosystem != "advisory" || p.Source != "windows-files" || p.Location != dir {
		t.Errorf("package = %+v", p)
	}
}

func TestExchangePackageLeftOut(t *testing.T) {
	// Not installed: nothing to report, nothing to warn about.
	if pkgs, w := exchangePackage(exchangeInstall{}); pkgs != nil || w != "" {
		t.Errorf("not installed: %v, %q", pkgs, w)
	}
	// Installed but unreadable, or not a 15.x build: left out with a warning.
	if pkgs, w := exchangePackage(exchangeInstall{Installed: true, Dir: "D:\\Exchange"}); pkgs != nil || !strings.Contains(w, "D:\\Exchange") {
		t.Errorf("unreadable: %v, %q", pkgs, w)
	}
	if pkgs, w := exchangePackage(exchangeInstall{Installed: true, Version: fileVersion{14, 3, 123, 4}, HasVersion: true}); pkgs != nil || !strings.Contains(w, "14.3.123.4") {
		t.Errorf("old series: %v, %q", pkgs, w)
	}
}
