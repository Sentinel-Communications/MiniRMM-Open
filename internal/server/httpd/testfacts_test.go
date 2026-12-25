package httpd_test

import (
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// testFacts is facts.Collect with what matters for updates and alerts fixed:
// a healthy Debian 13. So tests don't depend on the machine they run on: on
// Ubuntu 24.04 every test host would be offered a release upgrade, and where
// a service has failed, every one would have an alert about it.
func testFacts(version string) api.Facts {
	f := facts.Collect(version)
	f.OSID, f.OSVersion, f.OSPretty = "debian", "13", "Debian GNU/Linux 13 (trixie)"
	f.CPUs, f.Load1, f.Load5, f.Load15 = 4, 0.1, 0.1, 0.1
	f.MemTotalKB, f.MemAvailKB = 8<<20, 6<<20
	f.DiskTotalKB, f.DiskAvailKB = 100<<20, 60<<20
	f.Disks = []api.DiskUse{{Mount: "/", FS: "ext4", TotalKB: 100 << 20, AvailKB: 60 << 20}}
	f.ServicesKnown, f.FailedServices, f.SMART = true, nil, nil
	return f
}
