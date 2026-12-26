package cmd

import (
	"fmt"

	"github.com/TITeee/heretix-cli/collector"
)

const buildToolsFlagHelp = "Run go, mvn and ruby in the scanned directories for complete dependencies. Only for code you trust: it can run code from there"

// useBuildTools applies --build-tools. An image has no use for it: its projects are
// not this host's to build.
func useBuildTools(on, image bool) error {
	if on && image {
		return fmt.Errorf("--build-tools runs programs of this host on the scanned files, which is not done for an image: leave it out with --image and --dockerfile")
	}
	collector.BuildTools = on
	return nil
}
