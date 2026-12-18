//go:build windows

package relup

import "errors"

// Statfs is not used on Windows: release upgrades are Linux only, and the
// agent refuses the jobs before a precheck runs.
func Statfs(string) (uint64, error) {
	return 0, errors.New("release upgrades are not available on Windows")
}
