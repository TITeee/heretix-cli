package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TITeee/heretix-cli/container"
	"github.com/TITeee/heretix-cli/termsafe"
)

// resolveScanPath checks --scan-path before anything is read from it: a walk of a
// path that is missing, unreadable or not a directory finds nothing, which would
// read as a clean result. A link is replaced by the directory it stands for,
// because a walk does not follow the link it starts at.
func resolveScanPath(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("--scan-path: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("--scan-path %s: not a directory", path)
	}
	dir, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("--scan-path: %w", err)
	}
	defer dir.Close()
	if _, err := dir.Readdirnames(1); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("--scan-path %s: %w", path, err)
	}

	// Cleaned: with a trailing separator Lstat looks at the directory, not the link.
	entry, err := os.Lstat(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("--scan-path: %w", err)
	}
	if entry.IsDir() {
		return path, nil
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("--scan-path: %w", err)
	}
	return target, nil
}

// scanPathLabel names the scan path in progress output, and where a link leads.
func scanPathLabel(given, root string) string {
	if given == root {
		return given
	}
	return given + " -> " + root
}

// validReportFormat checks the --format of check, scan and detect.
func validReportFormat(format string) error {
	if format != "table" && format != "json" {
		return fmt.Errorf("--format %q: use table or json", format)
	}
	return nil
}

// validDockerfileFlag refuses --dockerfile without --image, which would scan this
// host and not look at the Dockerfile.
func validDockerfileFlag(image, dockerfile string) error {
	if dockerfile != "" && image == "" {
		return errors.New("--dockerfile adds the base image to an image scan: give the image with --image")
	}
	return nil
}

// imagesToScan is the image and, with --dockerfile, the base image it is built on.
func imagesToScan(image, dockerfile string) ([]string, error) {
	images := []string{image}
	if dockerfile == "" {
		return images, nil
	}
	base, err := container.BaseImage(dockerfile)
	if err != nil {
		return nil, fmt.Errorf("--dockerfile %s: %w", dockerfile, err)
	}
	if base == "" {
		fmt.Fprintln(os.Stderr, "Dockerfile base image is scratch: there is no base image to scan")
		return images, nil
	}
	fmt.Fprintf(os.Stderr, "Dockerfile base image detected: %s\n", termsafe.Text(base))
	return append(images, base), nil
}
