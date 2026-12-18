package httpd_test

import (
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// testFacts is facts.Collect with the operating system fixed to Debian 13,
// so tests don't depend on the machine they run on (on Ubuntu 24.04, for
// example, every test host would be offered a release upgrade).
func testFacts(version string) api.Facts {
	f := facts.Collect(version)
	f.OSID, f.OSVersion, f.OSPretty = "debian", "13", "Debian GNU/Linux 13 (trixie)"
	return f
}
