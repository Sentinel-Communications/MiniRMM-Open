package httpd

import "testing"

func TestPageNav(t *testing.T) {
	for _, c := range []struct {
		path, menu, tab, back string
	}{
		{"/hosts", "Hosts", "Hosts", ""},
		{"/hosts/abc", "Hosts", "", "Hosts"},
		{"/hosts/abc/release", "Hosts", "", "Hosts"},
		{"/inventory", "Hosts", "Inventory", ""},
		{"/approvals", "Updates", "Approvals", ""},
		{"/runs/x", "Updates", "", "Updates › Patch runs"},
		{"/policies/3", "Updates", "", "Updates › Policies"},
		{"/jobs/x", "Jobs", "", "Jobs"},
		{"/scripts/runs/x", "Jobs", "", "Jobs › Scripts"},
		{"/devices", "Devices", "", ""}, // one tab: no tab row
		{"/devices/x/edit", "Devices", "", "Devices"},
		{"/settings", "Settings", "Tunnel", ""},
		{"/settings/alerts", "Settings", "Alerts", ""},
		{"/settings/alerts/rules/new", "Settings", "", "Settings › Alerts"},
		{"/consoles", "Settings", "Remote console", ""},
		{"/consoles/x", "Settings", "", "Settings › Remote console"},
		{"/users", "Settings", "Users", ""},
		{"/account", "", "", ""},
	} {
		menu, tabs, back := pageNav(c.path, func(string) bool { return true })
		on, tab, b := "", "", ""
		for _, m := range menu {
			if m.On {
				on += m.Label
			}
		}
		for _, x := range tabs {
			if x.On {
				tab += x.Label
			}
		}
		if back != nil {
			b = back.Label
		}
		if on != c.menu || tab != c.tab || b != c.back {
			t.Errorf("%s: menu %q tab %q back %q", c.path, on, tab, b)
		}
	}
}
