package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/TITeee/heretix-cli/collector"
	"github.com/TITeee/heretix-cli/container"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/termsafe"
)

func validRebuildFlags(image string, check bool, base string) error {
	if image == "" && (check || base != "") {
		return errors.New("--check-rebuild and --newest-base are about an image: give it with --image")
	}
	if base != "" {
		if _, err := container.TagToRebuildOn(base); err != nil {
			return fmt.Errorf("--newest-base: %w", err)
		}
	}
	return nil
}

// checkRebuild looks up the newest build of the image's base and records its package versions in inv
// (collect --check-rebuild). It adds to the SBOM: when it cannot be done it says so, and the SBOM is
// written without it. Only a base the user named and that cannot be this image's is an error.
func checkRebuild(ctx context.Context, intr *interruptHandler, inv *inventory.Inventory, image container.Info, skip []string) error {
	base, err := rebuildBase(ctx, image)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(stderr, "Warning: --check-rebuild: could not tell which image %s is built on: %s.\n"+
			"  The SBOM is written without it. Name the image in the last FROM of its Dockerfile, for example: --newest-base node:22-slim\n",
			termsafe.Text(collectImage), termsafe.Text(err.Error()))
		return nil
	}

	fmt.Fprintf(stderr, "Checking the newest build of %s...\n", termsafe.Text(base))
	rootfs, info, cleanup, err := container.ExtractNewest(ctx, base, image.Platform, collectVerbose)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(stderr, "Warning: --check-rebuild: could not read %s from its registry (%s). The SBOM is written without it.\n",
			termsafe.Text(base), termsafe.Text(err.Error()))
		return nil
	}
	release := intr.onInterrupt(cleanup)
	var newest *inventory.Inventory
	intr.walk(func() { newest, err = collector.CollectAll(rootfs, skip, collectVerbose, true, info.Env) })
	release()
	cleanup()
	if err == nil && len(newest.FailedCollectors) > 0 {
		err = fmt.Errorf("not all of its packages could be read")
	}
	if err != nil {
		fmt.Fprintf(stderr, "Warning: --check-rebuild: %s: %s. The SBOM is written without it.\n", termsafe.Text(base), termsafe.Text(err.Error()))
		return nil
	}

	if newest.OS.ID != inv.OS.ID {
		if collectNewestBase != "" {
			return fmt.Errorf("--newest-base %s is %s, and %s is %s: it is not the image this one is built on",
				base, osLabel(newest.OS), collectImage, osLabel(inv.OS))
		}
		fmt.Fprintf(stderr, "Warning: --check-rebuild: the newest %s is %s, and this image is %s: they are not compared.\n",
			termsafe.Text(base), termsafe.Text(osLabel(newest.OS)), termsafe.Text(osLabel(inv.OS)))
		return nil
	}

	inv.SetNewestBase(inventory.NewestBase{Name: base, Built: info.Created}, newest.Packages)
	differ := 0
	for _, p := range inv.Packages {
		if p.InNewestBase != nil {
			differ++
		}
	}
	built := ""
	if !info.Created.IsZero() {
		built = ", built " + info.Created.UTC().Format("2006-01-02")
	}
	fmt.Fprintf(stderr, "Newest %s%s: %d of this image's packages are another version there\n", termsafe.Text(base), built, differ)
	return nil
}

// rebuildBase is the tag the image would be rebuilt on: named by the user, in the Dockerfile, or by
// the image itself.
func rebuildBase(ctx context.Context, image container.Info) (string, error) {
	if collectNewestBase != "" {
		return container.TagToRebuildOn(collectNewestBase)
	}
	if collectDockerfile != "" {
		base, err := container.BaseImage(collectDockerfile)
		if err != nil {
			return "", err
		}
		if base == "" {
			return "", errors.New("the Dockerfile starts from scratch, so there is no base")
		}
		return container.TagToRebuildOn(base)
	}
	fmt.Fprintf(stderr, "Looking for the image that %s is built on...\n", termsafe.Text(collectImage))
	return container.FindBase(ctx, collectImage, image)
}

func osLabel(os inventory.OSInfo) string {
	if os.ID == "" || os.ID == "unknown" {
		return "without a Linux distribution"
	}
	return os.ID
}
