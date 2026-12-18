package httpd_test

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func TestHostsList(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	ids := map[string]string{}
	for i, h := range []struct {
		name, role string
		sec, pend  int
		reboot     bool
	}{{"alpha", api.RoleGuest, 0, 5, false}, {"Bravo", api.RoleGuest, 2, 3, true}, {"charlie", api.RolePVENode, 1, 9, false}, {"delta", api.RoleGuest, 0, 0, false}, {"gone", api.RoleGuest, 4, 4, true}} {
		e := newFakeAgent(t, ts, h.name, "0.15.0", h.role, "02:00:00:00:02:0"+string(rune('1'+i)))
		ids[h.name] = e.id
		rep := &api.ScanReport{Manager: "apt", ScannedAt: time.Now().UTC(), SecurityKnown: true, RebootRequired: h.reboot}
		for n := range h.pend {
			rep.Packages = append(rep.Packages, api.PackageUpdate{Name: "p" + string(rune('a'+n)), Current: "1", Available: "2", Security: n < h.sec, Action: api.ActionUpgrade})
		}
		if err := e.c.SendScan(ctx, rep); err != nil {
			t.Fatal(err)
		}
	}
	set := func(name, sql string, args ...any) {
		t.Helper()
		if _, err := ts.st.DB().Exec("UPDATE agents SET "+sql+" WHERE id = ?", append(args, ids[name])...); err != nil {
			t.Fatal(err)
		}
	}
	set("alpha", "last_ip = '10.0.0.9', os_pretty = 'Debian 13'")
	set("Bravo", "last_ip = '10.0.0.10', os_pretty = 'Ubuntu 24.04'")
	set("charlie", "last_ip = '10.0.0.100', os_pretty = 'Debian 13'")
	set("delta", "last_ip = '203.0.113.5', last_transport = 'tunnel', ips = '[\"10.0.0.2\"]', last_seen = last_seen - 9000, os_pretty = 'Debian 13'")
	for name, free := range map[string]int{"alpha": 50, "Bravo": 5, "charlie": 60, "delta": 70, "gone": 50} {
		if _, err := ts.st.DB().Exec("UPDATE facts SET disk_total_kb = 100, disk_avail_kb = ?, mem_total_kb = 100, mem_avail_kb = 50 WHERE agent_id = ?", free, ids[name]); err != nil {
			t.Fatal(err)
		}
	}
	_ = ts.st.RevokeAgent(ctx, ids["gone"])

	row := regexp.MustCompile(`</span><a href="/hosts/[a-z0-9]+">([^<]+)</a>`)
	list := func(query string) string {
		t.Helper()
		r, body := b.get("/hosts" + query)
		_, part := b.get("/hosts/table" + query)
		names := func(s string) string {
			var out []string
			for _, m := range row.FindAllStringSubmatch(s, -1) {
				out = append(out, m[1])
			}
			return strings.Join(out, " ")
		}
		if r.StatusCode != 200 || names(body) != names(part) {
			t.Errorf("%s: %d, page %q, refresh %q", query, r.StatusCode, names(body), names(part))
		}
		return names(body)
	}
	for q, want := range map[string]string{
		"":                           "alpha Bravo charlie delta gone",
		"?sort=-host":                "delta charlie Bravo alpha gone", // revoked stays last
		"?show=attention":            "Bravo delta",
		"?show=security":             "Bravo charlie",
		"?show=reboot":               "Bravo",
		"?show=offline":              "delta",
		"?show=revoked":              "gone",
		"?show=bogus&sort=bogus":     "alpha Bravo charlie delta gone",
		"?sort=-updates":             "Bravo charlie alpha delta gone",
		"?sort=ip":                   "delta alpha Bravo charlie gone", // by number, and not the tunnel's address
		"?sort=-disk":                "Bravo alpha charlie delta gone",
		"?q=DEBIAN":                  "alpha charlie delta gone",
		"?q=debian+alp":              "alpha",
		"?q=10.0.0.10":               "Bravo charlie",
		"?show=security&q=ubuntu":    "Bravo",
		"?q=nothing-like-this":       "",
		"?q=%22%3E%3Cscript%3Ealert": "",
	} {
		if got := list(q); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
	_, body := b.get("/hosts?show=security&q=o&sort=-disk")
	for _, w := range []string{`Needs attention <b>2</b>`, `Offline <b>1</b>`, `Revoked <b>1</b>`, `17 updates pending, 3 security`, // counts ignore the search
		`href="/hosts?q=o&amp;show=reboot&amp;sort=-disk"`, `aria-sort="descending" class="num more"><a href="/hosts?q=o&amp;show=security&amp;sort=disk"`, `disk 95%`} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %s", w)
		}
	}
	if _, body := b.get("/hosts?q=%22%3E%3Cscript%3Ealert"); strings.Contains(body, "<script>alert") || !strings.Contains(body, "No hosts match") {
		t.Error("search not escaped, or no hint")
	}
	if strings.Contains(body, "patch-optional") {
		t.Error("a Windows action without a Windows host")
	}
	// A bulk action returns to the same list, and only ever to the list.
	for q, want := range map[string]string{
		"?show=security&q=o&sort=-disk&flash=old": "/hosts?q=o&show=security&sort=-disk",
		"":                          "/hosts",
		"//evil.example/?show=x":    "/hosts",
		"https://evil.example?q=hi": "/hosts",
	} {
		r, _ := b.post("/hosts/bulk", url.Values{"query": {q}, "action": {"scan"}, "id": {ids["Bravo"]}})
		u := r.Request.URL
		v := u.Query()
		if v.Get("flash") == "" || v.Get("flash") == "old" || u.Host != strings.TrimPrefix(b.base, "https://") {
			t.Errorf("%q went to %s", q, u)
		}
		v.Del("flash")
		got := u.Path
		if len(v) > 0 {
			got += "?" + v.Encode()
		}
		if got != want {
			t.Errorf("%q returned to %s, want %s", q, got, want)
		}
	}
}
