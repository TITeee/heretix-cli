package collector

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/TITeee/heretix-cli/inventory"
)

// Runtime facts: what the running processes of a host were doing with its OS
// packages when collect ran, read from /proc.
//
//   - in-use: a process had one of the package's executables or shared
//     libraries mapped (/proc/<pid>/maps, /proc/<pid>/exe). A package with
//     code files none of which is mapped is not in use; a package with no
//     code of its own (data, configuration, scripts for an interpreter) is
//     left undetermined, since /proc cannot tell whether it is used.
//   - needs-restart: a mapped file has been replaced on disk since the process
//     opened it (the kernel marks it "(deleted)"): the package was upgraded,
//     and the process runs the old code until it is restarted.
//   - used-by: the systemd units of those processes, or the command names of
//     processes outside a unit.
//
// All three describe the moment collect ran. A program that runs now and then
// (a cron job) is not seen, so "not in use" is not "never used". The running
// kernel is in use by definition; another installed kernel is not.

// RuntimeApplies says whether the runtime facts can be read for a scan: only
// on a Linux host scanned at its root, where /proc describes the processes
// that run the packages found. An image or a directory has no processes.
func RuntimeApplies(scanPath string) bool {
	return runtime.GOOS == "linux" && isFilesystemRoot(scanPath)
}

// ApplyRuntime reads /proc and sets InUse, NeedsRestart and UsedBy on the OS
// packages of inv. It needs root: /proc/<pid>/maps of another user's process
// is not readable otherwise, and facts read from only some processes would be
// wrong for the rest.
func ApplyRuntime(inv *inventory.Inventory, scanPath string, verbose bool) error {
	if os.Geteuid() != 0 {
		return errors.New("the in-use and needs-restart facts come from /proc/<pid>/maps, which only root can read for every process: run as root, or pass --process-info=off to leave them out")
	}
	procs, err := readProcesses("/proc", os.Getpid())
	if err != nil {
		return err
	}
	owners := osFileOwners(scanPath, verbose)
	n := applyRuntimeFacts(inv.Packages, owners, procs, kernelRelease())
	if verbose {
		log.Printf("[runtime] %d processes read, %d packages in use", len(procs), n)
	}
	return nil
}

// RunningOldCode names what runs OS code that has been replaced on disk since it started: the
// systemd units, and the command names of processes outside one, each sorted. It needs root, as
// ApplyRuntime does.
//
// The files are not traced to a package: after an upgrade the replaced one can belong to none
// (libgcc_s-11-20221121.so.1 became libgcc_s-11-20240719.so.1), and its process would be missed.
func RunningOldCode() (services, processes []string, err error) {
	if !RuntimeApplies("/") {
		return nil, nil, errors.New("the running processes can only be read on Linux")
	}
	if os.Geteuid() != 0 {
		return nil, nil, errors.New("only root can read every running process")
	}
	procs, err := readProcesses("/proc", os.Getpid())
	if err != nil {
		return nil, nil, err
	}
	services, processes = oldCode(procs)
	return services, processes, nil
}

func oldCode(procs []process) (services, processes []string) {
	units, others := map[string]bool{}, map[string]bool{}
	for _, p := range procs {
		for file := range p.deleted {
			if !isOSPath(file) {
				continue
			}
			if strings.HasSuffix(p.unit, ".service") {
				units[p.unit] = true
			} else {
				others[printable(p.unit)] = true
			}
			break
		}
	}
	return sortedKeys(units), sortedKeys(others)
}

// printable is a command name without its control characters: any user can name a process, and a
// line break in the name would let them write lines of their own into root's log.
func printable(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, name)
}

// isOSPath says whether packages install files there. Programs also run code from files they
// delete themselves (a library unpacked to /tmp, a memfd): that is not old, and a restart would
// change nothing.
func isOSPath(file string) bool {
	if strings.HasPrefix(file, "/usr/local/") {
		return false
	}
	for _, dir := range []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/"} {
		if strings.HasPrefix(file, dir) {
			return true
		}
	}
	return false
}

// process is what /proc says about one running process.
type process struct {
	unit    string          // systemd unit, or the command name outside one
	files   []string        // files mapped into it, its executable included
	deleted map[string]bool // those of them replaced on disk since
}

// readProcesses reads every process under procRoot but the caller's own.
// A process that disappears while being read is skipped; being unable to read
// any at all is an error, since the facts would then be silently empty.
func readProcesses(procRoot string, selfPid int) ([]process, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procRoot, err)
	}
	var procs []process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == selfPid {
			continue
		}
		p, ok := readProcess(filepath.Join(procRoot, e.Name()))
		if ok {
			procs = append(procs, p)
		}
	}
	if len(procs) == 0 {
		return nil, fmt.Errorf("no process could be read under %s", procRoot)
	}
	return procs, nil
}

func readProcess(dir string) (process, bool) {
	f, err := os.Open(filepath.Join(dir, "maps"))
	if err != nil {
		return process{}, false
	}
	defer f.Close()
	p := process{deleted: map[string]bool{}}
	seen := map[string]bool{}
	add := func(file string) {
		file, deleted := strings.CutSuffix(file, " (deleted)")
		if !strings.HasPrefix(file, "/") {
			return
		}
		if !seen[file] {
			seen[file] = true
			p.files = append(p.files, file)
		}
		if deleted {
			p.deleted[file] = true
		}
	}
	// address perms offset dev inode [path]; the path may hold spaces.
	//
	// Only executable mappings count. A process also maps data files: locale
	// definitions (/usr/lib/locale/C.utf8/LC_CTYPE, locale-archive), the kernel
	// module indexes udevd reads (modules.alias.bin), caches. Their packages
	// (glibc-common, kernel-modules-core) run no code in the process, and taking
	// them for "in use" put the kernel's findings on systemd-udevd. Every program
	// and shared library has its code mapped executable, so nothing is missed.
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.SplitN(scanner.Text(), " ", 6)
		if len(fields) == 6 && strings.Contains(fields[1], "x") {
			add(strings.TrimSpace(fields[5]))
		}
	}
	if scanner.Err() != nil {
		return process{}, false
	}
	// A static binary maps no library, so its own path is read from exe.
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		add(exe)
	}
	if len(p.files) == 0 {
		// A kernel thread: nothing of a package runs in it.
		return process{}, false
	}
	p.unit = processUnit(dir)
	return p, true
}

// processUnit names the systemd unit a process runs in, from its cgroup path
// ("0::/system.slice/ssh.service" is ssh.service); a process outside a unit
// (a session, a container's entry point) is named by its command.
func processUnit(dir string) string {
	if data, err := os.ReadFile(filepath.Join(dir, "cgroup")); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			// "<id>:<controllers>:<path>"; cgroup v2 has one line, "0::<path>".
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			for _, elem := range strings.Split(parts[2], "/") {
				if strings.HasSuffix(elem, ".service") {
					return elem
				}
			}
		}
	}
	if comm, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		if c := strings.TrimSpace(string(comm)); c != "" {
			return c
		}
	}
	return path.Base(dir)
}

// applyRuntimeFacts sets the facts on pkgs from the processes read and the
// file ownership of the OS packages; kernel is the running kernel's release
// (uname -r), "" when unknown. Returns how many packages are in use.
func applyRuntimeFacts(pkgs []inventory.Package, owners map[string]string, procs []process, kernel string) int {
	byOwner := map[string][]int{}
	for i, p := range pkgs {
		if osPackageSources[p.Source] {
			k := ownerKey(p.Source, p.Name, p.Version)
			byOwner[k] = append(byOwner[k], i)
		}
	}
	hasCode := map[string]bool{}
	for file, owner := range owners {
		if isCodePath(file) {
			hasCode[owner] = true
		}
	}

	usedBy := map[int]map[string]bool{}
	restartBy := map[int]map[string]bool{}
	note := func(m map[int]map[string]bool, i int, unit string) {
		if m[i] == nil {
			m[i] = map[string]bool{}
		}
		m[i][unit] = true
	}
	var renamed map[string]string // built on first need, see replacedLibraryOwner
	for _, proc := range procs {
		for _, file := range proc.files {
			owner := fileOwner(owners, file)
			if owner == "" && proc.deleted[file] {
				if renamed == nil {
					renamed = libraryOwnersBySoname(owners)
				}
				owner = replacedLibraryOwner(renamed, file)
			}
			if owner == "" {
				continue
			}
			for _, i := range byOwner[owner] {
				pkgs[i].InUse = inventory.BoolPtr(true)
				note(usedBy, i, proc.unit)
				// Only the processes that hold the replaced file need a restart;
				// one started after the upgrade has the new file already.
				if proc.deleted[file] {
					pkgs[i].NeedsRestart = true
					note(restartBy, i, proc.unit)
				}
			}
		}
	}
	for i, units := range usedBy {
		pkgs[i].UsedBy = sortedKeys(units)
	}
	for i, units := range restartBy {
		pkgs[i].RestartNeededBy = sortedKeys(units)
	}

	for i, p := range pkgs {
		if !osPackageSources[p.Source] || p.InUse != nil {
			continue
		}
		if hasCode[ownerKey(p.Source, p.Name, p.Version)] {
			pkgs[i].InUse = inventory.BoolPtr(false)
		}
	}

	if kernel != "" {
		for i, p := range pkgs {
			if running, isKernel := kernelPackage(p, kernel); isKernel {
				pkgs[i].InUse = inventory.BoolPtr(running)
			}
		}
	}

	n := 0
	for _, p := range pkgs {
		if p.InUse != nil && *p.InUse {
			n++
		}
	}
	return n
}

func sortedKeys(set map[string]bool) []string {
	list := make([]string, 0, len(set))
	for k := range set {
		list = append(list, k)
	}
	sort.Strings(list)
	return list
}

// sonamePrefix splits a versioned shared library path into the part that stays
// the same across upgrades of the same library: "/usr/lib64/libssl.so.3.5.5"
// gives "/usr/lib64/libssl.so.3". It returns "" for any other name, and for a
// path through a symlinked /lib64 or /lib the /usr side, as fileOwner does.
func sonamePrefix(file string) string {
	dir, base := path.Split(file)
	i := strings.Index(base, ".so.")
	if i < 0 {
		return ""
	}
	parts := strings.Split(base[i+len(".so."):], ".")
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return ""
		}
	}
	if !strings.HasPrefix(dir, "/usr/") {
		dir = "/usr" + dir
	}
	return dir + base[:i+len(".so.")] + parts[0]
}

// versionedStem matches a library with its version before the .so: libgcc_s-11-20240719.so.1,
// libelf-0.195.so.
var versionedStem = regexp.MustCompile(`^(.*/[^/]*?)(?:-[0-9][0-9.]*)+(\.so(?:\.[0-9]+)*)$`)

// stemPrefix is sonamePrefix for those names: what stays the same is the rest of the name, as
// "/usr/lib64/libgcc_s-*.so.1". It returns "" for any other name.
func stemPrefix(file string) string {
	m := versionedStem.FindStringSubmatch(file)
	if m == nil {
		return ""
	}
	if !strings.HasPrefix(file, "/usr/") {
		m[1] = "/usr" + m[1]
	}
	return m[1] + "-*" + m[2]
}

// libraryOwnersBySoname indexes the owned shared libraries by sonamePrefix and stemPrefix,
// keeping a prefix only when one package owns every file under it.
func libraryOwnersBySoname(owners map[string]string) map[string]string {
	index := map[string]string{}
	for file, owner := range owners {
		for _, key := range []string{sonamePrefix(file), stemPrefix(file)} {
			if key == "" {
				continue
			}
			if prev, ok := index[key]; !ok {
				index[key] = owner
			} else if prev != owner {
				index[key] = "" // ambiguous: owned by more than one package
			}
		}
	}
	return index
}

// replacedLibraryOwner finds the package of a shared library that an upgrade
// replaced under a new name. RPM-based distributions install a library under
// its full version (libssl.so.3.5.5, with libssl.so.3 a symlink to it), so the
// file a process still maps after an upgrade is owned by no package any more:
// the package now owns libssl.so.3.5.9 in the same directory. Without this,
// the process would count neither as using the package nor as needing a
// restart. dpkg-based distributions keep the name and never get here.
func replacedLibraryOwner(index map[string]string, file string) string {
	if owner := index[sonamePrefix(file)]; owner != "" {
		return owner
	}
	return index[stemPrefix(file)]
}

// fileOwner looks a mapped file up among the owned ones, on either side of a
// merged /usr: the kernel reports the path it opened, a package list may
// carry the other.
func fileOwner(owners map[string]string, file string) string {
	if o := owners[file]; o != "" {
		return o
	}
	if rest, ok := strings.CutPrefix(file, "/usr"); ok {
		return owners[rest]
	}
	return owners["/usr"+file]
}

// isCodePath says whether a file an OS package owns is an executable or a
// shared library, the kinds of file a process maps. Scripts in bin count too:
// their interpreter maps nothing of theirs, but a running script shows up as
// a process whose exe is the interpreter, so the heuristic errs the other way
// only for libraries written in an interpreted language, which are left
// undetermined by having no such file.
func isCodePath(file string) bool {
	rel, _ := strings.CutPrefix(file, "/usr")
	// Programs: directly in bin or sbin; anywhere under libexec, where helper
	// programs live in per-package directories; systemd's own daemons.
	for _, dir := range []string{"/bin/", "/sbin/"} {
		if rest, ok := strings.CutPrefix(rel, dir); ok && rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	for _, dir := range []string{"/libexec/", "/lib/systemd/"} {
		if rest, ok := strings.CutPrefix(rel, dir); ok && rest != "" && !strings.HasSuffix(rest, "/") {
			return true
		}
	}
	base := path.Base(rel)
	return strings.Contains(base, ".so") && !strings.HasSuffix(base, ".ko")
}

// kernelPackage reports whether p is a kernel package and, if so, whether it is
// the one running: dpkg names it linux-image-<release>, rpm's kernel-core
// (kernel on older releases) carries <version>-<release>.<arch>. Alpine's
// kernel version does not match uname -r by name, and is left undetermined.
func kernelPackage(p inventory.Package, release string) (running, isKernel bool) {
	switch p.Source {
	case "dpkg":
		// The kernel image and its modules are named after the release they
		// belong to: linux-image-6.12.43+deb13-amd64, linux-modules-7.0.0-1014-aws.
		// Longer prefixes first, so linux-modules-extra- is not read as
		// linux-modules- with "extra-..." as the release.
		for _, prefix := range []string{"linux-image-unsigned-", "linux-image-", "linux-modules-extra-", "linux-modules-"} {
			rest, ok := strings.CutPrefix(p.Name, prefix)
			if !ok {
				continue
			}
			if rest == "" || rest[0] < '0' || rest[0] > '9' {
				// linux-image-amd64, linux-modules-extra-aws and the like are metapackages.
				return false, false
			}
			return rest == release, true
		}
		return false, false
	case "rpm":
		// The kernel and its modules come in subpackages of one version,
		// uname -r being <version>-<release>.<arch>.
		switch p.Name {
		case "kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra":
			return p.Version+"."+p.Arch == release, true
		}
		return false, false
	}
	return false, false
}
