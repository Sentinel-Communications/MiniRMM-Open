package httpd

import (
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func TestServerHostNoScripts(t *testing.T) {
	defer SetOwnMachineID("abc123")()
	c := scriptConfig{Enabled: true, AllHosts: true}
	a := &store.Agent{MachineID: "ABC123\n", ScriptsMode: api.ScriptsOn, OSID: "debian"}
	if why := c.refusal(a, api.LangShell); why != "it runs the MiniRMM server" {
		t.Errorf("own host: %q", why)
	}
	a.MachineID = "other"
	if why := c.refusal(a, api.LangShell); why != "" {
		t.Errorf("other host: %q", why)
	}
	defer SetOwnMachineID("")()
	a.MachineID = ""
	if why := c.refusal(a, api.LangShell); why != "" {
		t.Errorf("unknown machine IDs: %q", why)
	}
}
