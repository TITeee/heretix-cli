package collector

import "path/filepath"

// BuildTools lets the collectors run go, mvn and ruby in the scanned directories
// (--build-tools). They resolve what the files alone do not say, but what is scanned
// then decides what runs: a Gemfile is a Ruby program, and a Maven project can load
// extensions. So it is off unless asked for, and never applies to an image.
var BuildTools bool

func mayRunBuildTools(isContainer bool) bool { return BuildTools && !isContainer }

// buildToolsHint ends a warning about what is missing without them. For an image
// there is nothing to suggest.
func buildToolsHint(isContainer bool) string {
	if isContainer {
		return ""
	}
	return " If you trust the scanned code, add --build-tools."
}

// noProjectDir is where a command runs that asks about the host and not about a
// project: npm, pnpm and pip read settings from the directory they are started in.
func noProjectDir() string {
	dir, err := filepath.Abs(".")
	if err != nil {
		return string(filepath.Separator)
	}
	return filepath.VolumeName(dir) + string(filepath.Separator)
}
