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

// On the tunnel only the host's own config allows consoles and scripts.
func TestTunnelHostNeedsOwnConfig(t *testing.T) {
	for _, c := range []struct {
		transport, mode string
		want            bool
	}{{"lan", "auto", true}, {"tunnel", "auto", false}, {"tunnel", "on", true}} {
		a := &store.Agent{MachineID: "x", OSID: "debian", Console: "root", ConsoleMode: c.mode, ScriptsMode: c.mode, LastTransport: c.transport}
		if got := (consoleConfig{Enabled: true, AllHosts: true}).allows(a); got != c.want {
			t.Errorf("%s/%s: console %t", c.transport, c.mode, got)
		}
		if why := (scriptConfig{Enabled: true, AllHosts: true}).refusal(a, "sh"); (why == "") != c.want {
			t.Errorf("%s/%s: script %q", c.transport, c.mode, why)
		}
	}
}
