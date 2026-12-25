//go:build windows

package journal

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
)

// systemBootID uses the BootId counter Windows keeps in the registry; it
// goes up by one on every boot. Where it is missing, the boot time to the
// minute stands in (from the uptime, so it can't be moved by the clock).
func systemBootID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if n, _, err := k.GetIntegerValue("BootId"); err == nil {
			return fmt.Sprintf("bootid-%d", n)
		}
	}
	return fmt.Sprintf("boot-%d", time.Now().Add(-osutil.SinceBoot()).Unix()/60)
}
