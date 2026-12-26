//go:build windows

package collector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// newHive makes an empty hive file and opens it for this process.
func newHive(file string) (registry.Key, error) {
	path, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return 0, err
	}
	var key syscall.Handle
	if code, _, _ := advapi32.NewProc("RegLoadAppKeyW").Call(uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&key)), uintptr(registry.ALL_ACCESS), 0, 0); code != 0 {
		return 0, fmt.Errorf("make a hive: %w", syscall.Errno(code))
	}
	return registry.Key(key), nil
}

// noCopyLeft checks that neither a copy nor its name under HKEY_USERS remains.
func noCopyLeft(t *testing.T) {
	t.Helper()
	parent, err := profileCopyParent()
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(parent, profileCopyPrefix+"*")); len(left) != 0 {
		t.Errorf("copies left behind: %v", left)
	}
	names, err := registry.USERS.ReadSubKeyNames(-1)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasPrefix(name, profileCopyPrefix) {
			t.Errorf(`HKEY_USERS\%s is still loaded`, name)
		}
	}
}

// needAdmin fails the test on an error, but skips it when the error is for want
// of an administrator. CI runs as one, so there it always fails.
func needAdmin(t *testing.T, err error) {
	t.Helper()
	if os.Getenv("CI") == "" && (os.IsPermission(err) || errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)) {
		t.Skipf("not running as administrator: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// A signed-out user's program is read from a copy of the user's hive: the hive
// itself stays as it was, and the copy is gone afterwards.
func TestReadHiveCopy(t *testing.T) {
	hive := filepath.Join(t.TempDir(), "NTUSER.DAT")
	root, err := newHive(hive)
	if err != nil {
		t.Fatal(err)
	}
	k, _, err := registry.CreateKey(root, userUninstallKey+`\{python}`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"DisplayName": "Python 3.13.9 (64-bit)", "DisplayVersion": "3.13.9150.0"} {
		if err := k.SetStringValue(name, value); err != nil {
			t.Fatal(err)
		}
	}
	k.Close()
	root.Close()
	// Windows lets go of the file a moment after its last key is closed.
	var before []byte
	for i := 0; i < 40; i++ {
		if before, err = os.ReadFile(hive); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}

	entries, err := readHiveCopy(hive, `HKU\S-1-5-21-1\`+userUninstallKey)
	needAdmin(t, err)
	if len(entries) != 1 || entries[0].DisplayName != "Python 3.13.9 (64-bit)" || entries[0].DisplayVersion != "3.13.9150.0" {
		t.Errorf("entries = %+v", entries)
	}
	if after, err := os.ReadFile(hive); err != nil || string(after) != string(before) {
		t.Errorf("the hive itself changed (err %v)", err)
	}
	noCopyLeft(t)
}

// The hive Windows copies for each new user: a real one, whose keys differ in
// their permissions, and that nobody has loaded.
func TestReadHiveCopy_DefaultUser(t *testing.T) {
	hive := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", "Default", "NTUSER.DAT")
	if _, err := os.Stat(hive); err != nil {
		needAdmin(t, err)
	}
	_, err := readHiveCopy(hive, `HKU\Default\`+userUninstallKey)
	needAdmin(t, err)
	noCopyLeft(t)
}

func TestReadHiveCopy_NotAHive(t *testing.T) {
	file := filepath.Join(t.TempDir(), "NTUSER.DAT")
	if err := os.WriteFile(file, []byte("not a hive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if entries, err := readHiveCopy(file, "x"); err == nil {
		t.Errorf("no error, entries %+v", entries)
	}
	noCopyLeft(t)
}

// The live registry of the machine the tests run on: it has programs, and
// reading every profile leaves no copy behind.
func TestReadUninstallEntries_Live(t *testing.T) {
	entries, unread, err := readUninstallEntries()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d entries, %d programs, unread profiles: %v", len(entries), len(installedPrograms(entries)), unread)
	if len(installedPrograms(entries)) == 0 {
		t.Error("no installed program found")
	}
	noCopyLeft(t)
}
