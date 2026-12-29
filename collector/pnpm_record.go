package collector

import (
	"path/filepath"
	"strings"

	"github.com/TITeee/heretix-cli/safefile"
)

// pnpmInstalledRecord returns the packages pnpm recorded as installed, as
// "name@version", from the lock.yaml it keeps in its virtual store. pnpm leaves
// the directory of a package it updated or removed in the store for a while, so
// the directories alone also list versions nothing uses any more. The record is
// of what is installed, unlike the project's pnpm-lock.yaml, which may be ahead
// of it.
//
// It is nil when there is no record, or none that can be relied on: a package
// left out by mistake would never be checked.
func pnpmInstalledRecord(storePath string) map[string]bool {
	data, err := safefile.ReadFile(filepath.Join(storePath, "lock.yaml"))
	if err != nil {
		return nil
	}
	content := string(data)
	major := pnpmLockfileMajor(content)
	record := map[string]bool{}
	section := ""
	complete := major < 9
	for line := range strings.Lines(content) {
		line = strings.TrimRight(line, " \r\n")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			section = line
			// In version 9 this section follows the packages; without it the file is cut short.
			complete = complete || section == "snapshots:"
			continue
		}
		if section != "packages:" || !strings.HasPrefix(line, "  ") || line[2] == ' ' {
			continue
		}
		key, ok := strings.CutSuffix(line[2:], ":")
		if !ok {
			continue
		}
		key = strings.Trim(key, `'"`)
		if major < 6 {
			if name, version := parsePnpmSlashKey(key); name != "" {
				record[name+"@"+version] = true
			}
			continue
		}
		key, _, _ = strings.Cut(strings.TrimPrefix(key, "/"), "(") // peer dependencies
		record[key] = true
	}
	if !complete || len(record) == 0 {
		return nil
	}
	return record
}

// pnpmLeftover reports whether a directory of the virtual store holds a package
// the record does not list. Only a package from a registry is judged
// ("name@1.2.3"): one from git, a tarball or another registry is written
// differently in the record and in the directory's name.
func pnpmLeftover(record map[string]bool, name, dirVersion, version string) bool {
	if record == nil || dirVersion[0] < '0' || dirVersion[0] > '9' || !strings.Contains(dirVersion, ".") ||
		strings.Contains(name, "+") {
		return false
	}
	return !record[name+"@"+version] && !record[name+"@"+dirVersion]
}
