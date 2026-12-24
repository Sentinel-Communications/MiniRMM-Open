package patcher

import "github.com/sentinel-communications/minirmm-open/internal/debver"

// CompareVersions compares two versions with dpkg's rules. It is also used
// for kernel release strings (6.12.8-1-pve, 6.6.14-0-lts), which these
// rules order correctly.
func CompareVersions(a, b string) int { return debver.Compare(a, b) }
