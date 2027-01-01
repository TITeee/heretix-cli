package cmd

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TITeee/heretix-cli/inventory"
)

// failedCollectors names the sources that could not be read, "" when all were.
func failedCollectors(inv *inventory.Inventory) string {
	var names []string
	for _, name := range inv.FailedCollectors {
		if !slices.Contains(names, name) { // an image and its base image can both fail
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

// unreadSources names the sources of the files that could not be read, as --skip takes them.
func unreadSources(inv *inventory.Inventory) string {
	var names []string
	for _, f := range inv.UnreadFiles {
		if !slices.Contains(names, f.Source) {
			names = append(names, f.Source)
		}
	}
	return strings.Join(names, ",")
}

// incompleteSBOM is the error collect ends with after writing an SBOM that lacks a
// source. The file is of use for looking into it, but a script must not go on to
// upload it: a host without its OS packages reads as one without their vulnerabilities.
//
// So for a file that could not be read, which can be all there is of an application.
func incompleteSBOM(inv *inventory.Inventory, path string) error {
	failed := failedCollectors(inv)
	if failed == "" {
		if len(inv.UnreadFiles) > 0 {
			return fmt.Errorf("%s is incomplete: %s could not be read (see the warning above). "+
				"If that is no loss, leave it out on purpose, with a narrower --scan-path or with --skip %s", path, inventory.CountUnread(inv.UnreadFiles), unreadSources(inv))
		}
		return nil
	}
	return fmt.Errorf("%s is incomplete: reading %s failed (see the warning above), so those packages are missing. "+
		"To leave a source out on purpose, add --skip %s", path, failed, strings.ReplaceAll(failed, " ", ""))
}
