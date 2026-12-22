package httpd_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func TestHostPageTabs(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	e := newFakeAgent(t, ts, "web-01", "0.15.0", api.RoleGuest, "02:00:00:00:00:21")
	if err := e.c.SendScan(ctx, &api.ScanReport{Manager: "apt", ScannedAt: time.Now().UTC(), SecurityKnown: true, RebootRequired: true, RebootReasons: []string{"new kernel"},
		Packages: []api.PackageUpdate{{Name: "openssl", Current: "1", Available: "2", Security: true, Action: api.ActionUpgrade}}}); err != nil {
		t.Fatal(err)
	}
	host := "/hosts/" + e.id
	// What each tab shows, and what only the others do.
	marks := map[string][]string{
		"overview": {"Patch security updates", "openssl", ">Resources<"},
		"jobs":     {">History<", "all jobs for this host"},
		"agent":    {"Update agent", "SMBIOS UUID", "Revoke agent", `name="transport"`, `name="group_id"`},
	}
	for tab := range marks {
		r, body := b.get(host + "?tab=" + tab)
		if r.StatusCode != 200 || strings.Count(body, `aria-current="page"`) != 1 || !strings.Contains(body, `?tab=`+tab+`" aria-current="page"`) {
			t.Errorf("%s: %d, or the wrong tab is current", tab, r.StatusCode)
		}
		for other, list := range marks {
			for _, m := range list {
				if strings.Contains(body, m) != (other == tab) {
					t.Errorf("tab %s: %q is shown: %v", tab, m, other != tab)
				}
			}
		}
		// On every tab: the header's buttons, and what needs attention.
		for _, m := range []string{"Scan now", "Reboot now", "A reboot is required."} {
			if !strings.Contains(body, m) {
				t.Errorf("tab %s lacks %q", tab, m)
			}
		}
		if strings.Contains(body, `required. <a href="?tab=overview">Show</a>`) == (tab == "overview") {
			t.Errorf("tab %s: notice link", tab)
		}
	}
	if _, body := b.get(host + "?tab=%22nonsense"); !strings.Contains(body, `?tab=overview" aria-current`) {
		t.Error("unknown tab")
	}
	// A form returns to the tab it is on.
	for path, f := range map[string]url.Values{
		"/transport": {"transport": {"lan"}, "code": {b.code()}},
		"/group":     {"group_id": {"1"}},
		"/jobs":      {"action": {"update-agent"}},
	} {
		if r, _ := b.post(host+path, f); r.Request.URL.Query().Get("tab") != "agent" || flashOf(r) == "" {
			t.Errorf("%s went to %s", path, r.Request.URL)
		}
	}
	if r, body := b.post(host+"/jobs", url.Values{"action": {"patch-security"}}); r.Request.URL.Query().Get("tab") != "" || !strings.Contains(body, "Latest jobs") {
		t.Errorf("patch went to %s", r.Request.URL)
	}
	// Revoked: no actions left but deleting it, which is where the page opens.
	_, body := b.post(host+"/revoke", url.Values{})
	_, plain := b.get(host)
	for _, p := range []string{body, plain} {
		if !strings.Contains(p, "Delete host") || strings.Contains(p, "Scan now") || strings.Contains(p, "Reboot now") || strings.Contains(p, "reboot is required") || strings.Contains(p, "Update agent") {
			t.Error("revoked host's page")
		}
	}
	// A Proxmox node has no patch, reboot or single update buttons.
	n := newFakeAgent(t, ts, "pve-a", "0.15.0", api.RolePVENode, "02:00:00:00:00:22")
	for _, tab := range []string{"overview", "jobs", "agent"} {
		if _, body := b.get("/hosts/" + n.id + "?tab=" + tab); strings.Contains(body, "/jobs\" class=\"inline\"") || !strings.Contains(body, "Scan now") {
			t.Errorf("node, tab %s", tab)
		}
	}
}
