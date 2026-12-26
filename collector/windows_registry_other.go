//go:build !windows

package collector

import "errors"

// readWindowsVersion is never reached off Windows: CollectAll registers the
// WindowsCollector only on a Windows host.
func readWindowsVersion() (windowsVersion, error) {
	return windowsVersion{}, errors.New("not running on Windows")
}

func readWindowsFeatures() ([]string, error) {
	return nil, errors.New("not running on Windows")
}

func readUninstallEntries() ([]uninstallEntry, []error, error) {
	return nil, nil, errors.New("not running on Windows")
}

// CleanupTemporary has nothing to delete off Windows.
func CleanupTemporary() {}

func readSQLServer() ([]sqlServerInstance, error) {
	return nil, errors.New("not running on Windows")
}

func readExchange() (exchangeInstall, error) {
	return exchangeInstall{}, errors.New("not running on Windows")
}

func readDotNetFramework() (dotNetFrameworkInstall, error) {
	return dotNetFrameworkInstall{}, errors.New("not running on Windows")
}
