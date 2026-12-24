package httpd_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
)

func TestVulnerabilities(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	lists := map[string]string{
		"debian.json.gz": `{"openssl": {
			"CVE-2026-0001": {"description": "<script>alert(1)</script> openssl", "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.4-1", "urgency": "low"}}},
			"CVE-2026-0002": {"description": "Waiting", "releases": {"trixie": {"status": "open", "urgency": "low"}}}}}`,
		"exploited.json": `{"vulnerabilities":[{"cveID":"CVE-2026-0001","vulnerabilityName":"OpenSSL flaw","dateAdded":"2026-12-01"}]}`,
		"resolute.xml.bz2": `<oval_definitions><definitions><definition class="vulnerability"><metadata><description>Rated</description><advisory><cve priority="high" cvss_score="8.1">CVE-2026-0001</cve></advisory></metadata>
			<criteria><criterion comment="openssl source package in resolute, might be affected and may need fixing."/></criteria></definition></definitions></oval_definitions>`,
	}
	var hits, unchanged atomic.Int32
	var fail atomic.Bool
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.RawQuery != "" || r.Method != http.MethodGet || r.ContentLength > 0 {
			t.Errorf("a list's publisher was sent %s %s", r.Method, r.URL)
		}
		if fail.Load() {
			w.WriteHeader(500)
			return
		}
		if r.Header.Get("If-None-Match") == `"1"` {
			unchanged.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"1"`)
		_, _ = w.Write([]byte(lists[strings.TrimPrefix(r.URL.Path, "/")]))
	}))
	defer src.Close()
	ts.srv.SetVulnSource(func(n string) string { return src.URL + "/" + n }, src.Client())

	host := func(name, mac, version string, sources bool) *fakeAgent {
		a := newFakeAgent(t, ts, name, "0.19.0", "", mac)
		a.f.OSID, a.f.OSVersion = "debian", "13"
		a.checkin()
		if err := a.c.SendInventory(ctx, &api.Inventory{CollectedAt: time.Now(), Manager: "dpkg", Sources: sources,
			Software: []api.Software{{Name: "libssl3t64", Version: version, Source: "openssl"}}}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	bad, good := host("badhost", "02:00:00:00:30:01", "3.5.1-1", true), host("goodhost", "02:00:00:00:30:02", "3.5.4-1", true)
	host("oldagent", "02:00:00:00:30:03", "3.5.1-1", false)
	now := time.Now()
	once := func(force bool) error { t.Helper(); return ts.srv.VulnsOnce(ctx, now, force) }

	// Off until an admin turns it on.
	if err := once(true); err != nil || hits.Load() != 0 {
		t.Fatalf("while off: %v, %d requests", err, hits.Load())
	}
	if _, body := b.get("/vulns"); !strings.Contains(body, "Nothing about your hosts is sent") {
		t.Error("page while off")
	}
	b.post("/vulns", url.Values{"enabled": {"1"}})
	if err := once(false); err != nil {
		t.Fatal(err)
	}
	_, body := b.get("/vulns")
	for _, w := range []string{"CVE-2026-0001", "exploited", ">high<", "update 1 host", "update its agent to 0.19 or later", "2 hosts checked"} {
		if !strings.Contains(body, w) {
			t.Errorf("list lacks %q", w)
		}
	}
	if strings.Contains(body, "CVE-2026-0002") || strings.Contains(body, "<script>alert") {
		t.Error("the list shows one without a fix, or unescaped text")
	}
	if _, body := b.get("/vulns?show=none"); !strings.Contains(body, "CVE-2026-0002") {
		t.Error("no-fix list")
	}
	if _, body := b.get("/vulns/CVE-2026-0001"); !strings.Contains(body, "badhost") || strings.Contains(body, "goodhost") || !strings.Contains(body, "OpenSSL flaw") || !strings.Contains(body, "CVSS 8.1") {
		t.Error("CVE page")
	}
	if _, body := b.get("/hosts/" + bad.id + "?tab=vulns"); !strings.Contains(body, "3.5.4-1") || !strings.Contains(body, "known to be exploited in attacks") {
		t.Error("host tab")
	}
	if _, body := b.get("/hosts/" + good.id); strings.Contains(body, "known to be exploited in attacks") {
		t.Error("a fixed host has the notice")
	}
	for _, p := range []string{"/vulns/CVE-1999-0001", "/vulns/%3Cscript%3E"} {
		if r, _ := b.get(p); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	if n := count(t, ts, "alerts WHERE type = 'vuln-exploited'"); n != 1 {
		t.Errorf("%d alerts", n)
	}
	// Nothing changed: no work. A day later only what changed is fetched,
	// and nothing is told twice.
	n := hits.Load()
	now = now.Add(2 * time.Hour)
	if err := once(false); err != nil || hits.Load() != n {
		t.Errorf("unchanged hosts: %v, %d more requests", err, hits.Load()-n)
	}
	now = now.Add(24 * time.Hour)
	if err := once(false); err != nil || unchanged.Load() != 3 || count(t, ts, "alerts WHERE type = 'vuln-exploited'") != 1 {
		t.Errorf("next day: %v, %d unchanged", err, unchanged.Load())
	}
	// Publishers failing: what is known stays, and the page says so.
	fail.Store(true)
	now = now.Add(25 * time.Hour)
	if err := once(false); err == nil {
		t.Error("a failed download was not reported")
	}
	if _, body := b.get("/vulns"); !strings.Contains(body, "The last check failed") || !strings.Contains(body, "CVE-2026-0001") {
		t.Error("page after a failure")
	}
	fail.Store(false)
	// Patched: gone as soon as the inventory comes, without the lists.
	n = hits.Load()
	if err := bad.c.SendInventory(ctx, &api.Inventory{CollectedAt: time.Now(), Manager: "dpkg", Sources: true,
		Software: []api.Software{{Name: "libssl3t64", Version: "3.5.4-1", Source: "openssl"}}}); err != nil {
		t.Fatal(err)
	}
	if count(t, ts, "host_vulns WHERE cve = 'CVE-2026-0001'") != 0 || count(t, ts, "host_vulns WHERE cve = 'CVE-2026-0002'") != 2 || hits.Load() != n {
		t.Error("after patching")
	}
	// Turned off: forgotten.
	b.post("/vulns", url.Values{"enabled": {""}})
	if count(t, ts, "host_vulns") != 0 {
		t.Error("turned off, but results are kept")
	}
	if r, _ := b.post("/vulns", url.Values{"check": {"1"}}); !strings.Contains(flashOf(r), "Turn the check on first") {
		t.Error("check while off")
	}
}

func TestWebsites(t *testing.T) {
	e := setupM14(t, "")
	res := monitor.WebResult{Status: 200, Millis: 42, Expires: time.Now().Add(90 * 24 * time.Hour), Issuer: "Let's Encrypt R1"}
	var asked monitor.WebCheck
	e.ts.srv.SetWebProbe(func(_ context.Context, c monitor.WebCheck) monitor.WebResult { asked = c; return res })
	if _, body := e.b.get("/devices/new?kind=web"); !strings.Contains(body, "Add website or certificate") {
		t.Fatal("form")
	}
	f := url.Values{"kind": {"web"}, "name": {"Shop"}, "url": {"shop.example.com/login"}, "enabled": {"1"}, "interval": {"300"}, "down_after": {"1"}, "cert_days": {"21"}, "text": {"Sign in"}}
	for k, v := range map[string]string{"url": "ftp://x", "name": "", "cert_days": "-1", "status": "7", "interval": "1"} {
		g := url.Values{}
		for a, b := range f {
			g[a] = b
		}
		g.Set(k, v)
		if r, _ := e.b.post("/devices", g); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s=%q: %d", k, v, r.StatusCode)
		}
	}
	r, body := e.b.post("/devices", f)
	e.id = strings.TrimPrefix(r.Request.URL.Path, "/devices/")
	if !strings.Contains(flashOf(r), "It answered in 42 ms") || !strings.Contains(body, "Let&#39;s Encrypt R1") || asked.URL != "https://shop.example.com/login" || asked.Text != "Sign in" {
		t.Fatalf("add: %q %+v", flashOf(r), asked)
	}
	if _, body := e.b.get("/devices"); !strings.Contains(body, "days left") || !strings.Contains(body, "Website") {
		t.Error("list")
	}
	if _, body := e.b.get("/devices/" + e.id + "/edit"); !strings.Contains(body, "shop.example.com/login") {
		t.Error("edit form")
	}
	expect := func(what string, n int) {
		t.Helper()
		if got := e.sent(what); got != n {
			t.Errorf("%q sent %d times, want %d", what, got, n)
		}
	}
	res.Error, res.Status = "it answers with status 500", 500
	e.check(t)
	expect("Shop is down", 1)
	res.Error, res.Status = "", 200
	e.check(t)
	expect("Shop is back up", 1)
	res.Expires = time.Now().Add(10*24*time.Hour + time.Hour)
	e.check(t)
	e.check(t)
	expect("the certificate expires in 10 days", 1)
	res.Expires = time.Now().Add(-time.Hour)
	e.check(t)
	e.check(t)
	expect("the certificate expired on", 1)
	res.Expires, res.CertError = time.Now().Add(80*24*time.Hour), "it is for another name"
	e.check(t)
	e.check(t)
	expect("browsers don't accept the certificate", 1)
	f.Set("any_cert", "1")
	e.b.post("/devices/"+e.id, f)
	if _, body := e.b.get("/devices/" + e.id); strings.Contains(body, "<h2>Problems</h2>") {
		t.Error("problems left though none is watched")
	}
}
