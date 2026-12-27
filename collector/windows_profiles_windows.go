//go:build windows

package collector

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/TITeee/heretix-cli/safefile"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A program installed for one user only is registered in that user's hive
// (NTUSER.DAT). Windows has the hives of the signed-in users loaded, under
// HKEY_USERS. The file of a user who is signed out is copied, and the copy is
// loaded there under a name of its own, read, unloaded and deleted before the
// next one is made: loading the file itself could write to it. Only the
// Uninstall key is read. RegLoadAppKey would not need a name under HKEY_USERS,
// but it refuses a hive whose keys differ in their permissions, as a user's do.

const (
	profileListKey    = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	userUninstallKey  = `Software\Microsoft\Windows\CurrentVersion\Uninstall`
	profileCopyPrefix = "heretix-cli-profile-"
)

// userSID matches the accounts of people: local and domain users, and Entra ID
// ones. Service accounts and "<SID>.bak" leftovers are not.
var userSID = regexp.MustCompile(`^S-1-(5-21|12-1)(-\d+)+$`)

var (
	advapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procRegLoadKey   = advapi32.NewProc("RegLoadKeyW")
	procRegUnLoadKey = advapi32.NewProc("RegUnLoadKeyW")
)

// readUserUninstallEntries reads what is registered for each user with a
// profile on the host. unread says which profiles could not be read, and why.
func readUserUninstallEntries() (entries []uninstallEntry, unread []error) {
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		return nil, []error{fmt.Errorf("list the user profiles: %w", err)}
	}
	defer list.Close()
	sids, err := list.ReadSubKeyNames(-1)
	if err != nil {
		return nil, []error{fmt.Errorf("list the user profiles: %w", err)}
	}
	removeStaleProfileCopies()
	for _, sid := range sids {
		if !userSID.MatchString(sid) {
			continue
		}
		dir := profileDir(list, sid)
		more, err := readUserProfile(sid, dir)
		if err != nil {
			unread = append(unread, fmt.Errorf("%s: %w", dir, err))
			continue
		}
		user := accountName(sid, dir)
		for i := range more {
			more[i].InstalledFor = user
		}
		entries = append(entries, more...)
	}
	return entries, unread
}

func profileDir(list registry.Key, sid string) string {
	k, err := registry.OpenKey(list, sid, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	path, _, _ := k.GetStringValue("ProfileImagePath")
	if expanded, err := registry.ExpandString(path); err == nil {
		return expanded
	}
	return path
}

// accountName is "DOMAIN\user", or the profile directory's name when the
// account is gone or its domain cannot be asked.
func accountName(sid, dir string) string {
	if s, err := windows.StringToSid(sid); err == nil {
		if account, domain, _, err := s.LookupAccount(""); err == nil && account != "" {
			if domain == "" {
				return account
			}
			return domain + `\` + account
		}
	}
	if dir != "" {
		return filepath.Base(dir)
	}
	return sid
}

func readUserProfile(sid, dir string) ([]uninstallEntry, error) {
	shown := `HKU\` + sid + `\` + userUninstallKey
	loaded, err := registry.OpenKey(registry.USERS, sid, registry.READ)
	if err == nil {
		defer loaded.Close()
		return uninstallEntriesOf(loaded, shown)
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return nil, err
	}
	if dir == "" {
		return nil, errors.New("the profile has no directory")
	}
	hive := filepath.Join(dir, "NTUSER.DAT")
	if _, err := os.Stat(hive); errors.Is(err, os.ErrNotExist) {
		// A profile that was removed or never used: nothing is registered for it.
		return nil, nil
	}
	return readHiveCopy(hive, shown)
}

// uninstallEntriesOf reads the Uninstall key under a user's root key. A user
// for whom nothing was installed has none.
func uninstallEntriesOf(root registry.Key, shown string) ([]uninstallEntry, error) {
	entries, err := readUninstallView(root, userUninstallKey, 0, shown)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

// profileCopy is held for as long as a copy exists, which is a moment for each.
var profileCopy struct {
	sync.Mutex
	stopped bool // the run is ending: make no more copies
}

// CleanupTemporary waits until the copy of a user's registry hive that is being
// read, if any, is deleted, and lets no other be made. For a run that ends in
// the middle.
func CleanupTemporary() {
	profileCopy.Lock()
	defer profileCopy.Unlock()
	profileCopy.stopped = true
}

// readHiveCopy copies a hive, with its logs so that changes not yet written
// into it are there, to a directory only administrators can open, and reads
// the copy.
func readHiveCopy(hive, shown string) ([]uninstallEntry, error) {
	profileCopy.Lock()
	defer profileCopy.Unlock()
	if profileCopy.stopped {
		return nil, errors.New("the run is ending")
	}
	dir, err := makePrivateDir()
	if err != nil {
		return nil, err
	}
	defer func() {
		if dropErr := retry(func() error { return os.RemoveAll(dir) }); dropErr != nil {
			log.Printf("Warning: the copy of a user's registry in %s could not be deleted, delete it by hand: %v", dir, dropErr)
		}
	}()
	copied := filepath.Join(dir, filepath.Base(hive))
	if err := copyHiveFile(hive, copied); err != nil {
		return nil, err
	}
	for _, log := range []string{".LOG1", ".LOG2"} {
		_ = copyHiveFile(hive+log, copied+log)
	}
	name := filepath.Base(dir)
	if err := loadHive(name, copied); err != nil {
		return nil, err
	}
	defer func() {
		if dropErr := retry(func() error { return unloadHive(name) }); dropErr != nil {
			log.Printf("Warning: could not %v", dropErr)
		}
	}()
	root, err := registry.OpenKey(registry.USERS, name, registry.READ)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return uninstallEntriesOf(root, shown)
}

// retry is for what Windows refuses for a moment after a handle is closed.
func retry(f func() error) (err error) {
	for i := 0; i < 20; i++ {
		if err = f(); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// loadHive makes a hive file readable as HKEY_USERS\<name>.
func loadHive(name, file string) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	f, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	return withHivePrivileges(func() error {
		if code, _, _ := procRegLoadKey.Call(uintptr(registry.USERS), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(f))); code != 0 {
			return fmt.Errorf("load the registry hive: %w", syscall.Errno(code))
		}
		return nil
	})
}

func unloadHive(name string) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	return withHivePrivileges(func() error {
		if code, _, _ := procRegUnLoadKey.Call(uintptr(registry.USERS), uintptr(unsafe.Pointer(n))); code != 0 {
			return fmt.Errorf(`unload HKEY_USERS\%s: %w`, name, syscall.Errno(code))
		}
		return nil
	})
}

// withHivePrivileges runs f with the two privileges that loading a hive needs.
// Administrators have them switched off, and they are switched off again after:
// they would also open files past their permissions.
func withHivePrivileges(f func() error) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		n, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		p := windows.Tokenprivileges{PrivilegeCount: 1}
		p.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
		if err := windows.LookupPrivilegeValue(nil, n, &p.Privileges[0].Luid); err != nil {
			return err
		}
		// Without the right to it this still succeeds, and f fails with
		// "a required privilege is not held".
		var before windows.Tokenprivileges
		var size uint32
		if err := windows.AdjustTokenPrivileges(token, false, &p, uint32(unsafe.Sizeof(before)), &before, &size); err != nil {
			return err
		}
		if before.PrivilegeCount > 0 {
			defer func() { _ = windows.AdjustTokenPrivileges(token, false, &before, 0, nil, nil) }()
		}
	}
	return f()
}

func copyHiveFile(from, to string) error {
	in, err := safefile.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}

func profileCopyParent() (string, error) {
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(win, "Temp"), nil
}

// makePrivateDir makes a directory for one copy that only administrators and
// the system can open, whatever the parent would pass on.
func makePrivateDir() (string, error) {
	parent, err := profileCopyParent()
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	if err != nil {
		return "", err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	dir := filepath.Join(parent, fmt.Sprintf("%s%d-%d", profileCopyPrefix, os.Getpid(), time.Now().UnixNano()))
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	if err := windows.CreateDirectory(path, &sa); err != nil {
		return "", fmt.Errorf("make a directory for the copy: %w", err)
	}
	return dir, nil
}

// removeStaleProfileCopies deletes what a run that was killed left behind.
func removeStaleProfileCopies() {
	parent, err := profileCopyParent()
	if err != nil {
		return
	}
	dirs, _ := filepath.Glob(filepath.Join(parent, profileCopyPrefix+"*"))
	for _, dir := range dirs {
		if info, err := os.Lstat(dir); err == nil && info.IsDir() && time.Since(info.ModTime()) > time.Hour {
			_ = unloadHive(filepath.Base(dir))
			_ = os.RemoveAll(dir)
		}
	}
}
