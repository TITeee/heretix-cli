package cmd

import (
	"testing"

	"github.com/TITeee/heretix-cli/collector"
)

func TestUseBuildTools(t *testing.T) {
	defer func() { collector.BuildTools = false }()
	if err := useBuildTools(true, true); err == nil || collector.BuildTools {
		t.Errorf("accepted for an image (err %v, on %v)", err, collector.BuildTools)
	}
	if err := useBuildTools(true, false); err != nil || !collector.BuildTools {
		t.Errorf("refused for a directory (err %v, on %v)", err, collector.BuildTools)
	}
	if err := useBuildTools(false, true); err != nil || collector.BuildTools {
		t.Errorf("err %v, on %v", err, collector.BuildTools)
	}
}
