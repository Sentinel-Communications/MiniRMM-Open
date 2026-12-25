package vulns

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

const debianJSON = `{
 "openssl": {
  "CVE-2026-0001": {"description": "Fixed  in\nboth", "scope": "local", "releases": {
    "trixie": {"status": "resolved", "repositories": {"trixie": "3.5.1-1"}, "fixed_version": "3.5.4-1~deb13u1", "urgency": "not yet assigned"},
    "bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "not yet assigned"},
    "sid": {"status": "open", "urgency": "not yet assigned"}}},
  "CVE-2026-0002": {"releases": {"trixie": {"status": "open", "urgency": "unimportant"}}},
  "CVE-2026-0003": {"releases": {"trixie": {"status": "undetermined", "urgency": "low"}}},
  "TEMP-0000-AAAA": {"releases": {"trixie": {"status": "open", "urgency": "low"}}},
  "CVE-2026-0004": {"releases": {"trixie": {"status": "open", "urgency": "low"}}}},
 "linux": {"CVE-2026-0005": {"releases": {"trixie": {"status": "resolved", "fixed_version": "6.12.60-1", "urgency": "not yet assigned"}}}}
}`

func def(cve, prio, criteria string) string {
	return `<definition id="x" class="vulnerability" version="1"><metadata><title>t</title><description>About ` + cve + `</description>
<advisory from="security@ubuntu.com"><severity>S</severity><cve href="h" priority="` + prio + `" cvss_score="7.5">` + cve + `</cve></advisory></metadata>
<criteria><extend_definition comment="Ubuntu 26.04 LTS (resolute) is installed" />` + criteria + `</criteria></definition>`
}

func crit(c string) string { return `<criterion test_ref="t" comment="` + c + `" />` }

func oval(defs ...string) string {
	return `<?xml version="1.0"?><oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>
<definition id="i" class="inventory" version="1"><metadata><title>x</title></metadata></definition>` + strings.Join(defs, "") + `</definitions><tests><broken>`
}

func collectDebian(t *testing.T, s string) map[string]Entry {
	t.Helper()
	out := map[string]Entry{}
	if err := Debian(strings.NewReader(s), map[string]bool{"trixie": true, "bookworm": true}, func(e Entry, _ string) { out[e.CVE+" "+e.Release] = e }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDebian(t *testing.T) {
	got := collectDebian(t, debianJSON)
	if len(got) != 3 || got["CVE-2026-0001 trixie"].Fixed != "3.5.4-1~deb13u1" || got["CVE-2026-0004 trixie"].Fixed != "" || !got["CVE-2026-0005 trixie"].Kernel {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []string{"", "[]", "{}", debianJSON[:400], `{"a": 1}`} {
		if err := Debian(strings.NewReader(bad), nil, func(Entry, string) {}); err == nil {
			t.Errorf("no error for %.20q", bad)
		}
	}
}

func TestUbuntu(t *testing.T) {
	x := oval(
		def("CVE-2026-1001", "high", crit("openssl package in resolute was vulnerable but has been fixed (note: '3.5.5-1ubuntu3').")),
		def("CVE-2026-1002", "medium", crit("curl source package in resolute, might be affected and may need fixing.")),
		def("CVE-2026-1003", "low", crit("ffmpeg package in esm-apps/resolute, is related to the CVE in some way and has been fixed (note: '7:8.0-1ubuntu1+esm1').")),
		def("CVE-2026-1004", "negligible", crit("bash source package in resolute, might be affected and may need fixing.")),
		def("CVE-2026-1005", "critical", `<criteria operator="OR"><criteria>`+crit("Is kernel 'linux' running?")+crit("'linux' kernel in resolute was vulnerable but has been fixed (note: '7.0.0-38.38').")+`</criteria>`+crit("Is kernel 'linux-aws' running?")+`</criteria>`))
	got, info := map[string]Entry{}, map[string]Info{}
	if err := Ubuntu(strings.NewReader(x), "resolute", func(c string, i Info, es []Entry) {
		info[c] = i
		for _, e := range es {
			got[c+" "+e.Source] = e
		}
	}); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]Entry{
		"CVE-2026-1001 openssl":   {Fixed: "3.5.5-1ubuntu3"},
		"CVE-2026-1002 curl":      {},
		"CVE-2026-1003 ffmpeg":    {Fixed: "7:8.0-1ubuntu1+esm1", Pro: true},
		"CVE-2026-1005 linux":     {Fixed: "7.0.0-38.38", Kernel: true},
		"CVE-2026-1005 linux-aws": {Kernel: true},
	} {
		g, ok := got[k]
		if !ok || g.Fixed != want.Fixed || g.Pro != want.Pro || g.Kernel != want.Kernel {
			t.Errorf("%s: %+v (found %t)", k, g, ok)
		}
	}
	if len(got) != 5 || info["CVE-2026-1005"].Severity != "critical" || info["CVE-2026-1001"].CVSS != "7.5" {
		t.Errorf("%d entries, %+v", len(got), info)
	}
	// A format it doesn't know is an error, not "no vulnerabilities".
	for _, bad := range []string{oval(), oval(def("CVE-2026-1001", "high", crit("something new"))), x[:900]} {
		if err := Ubuntu(strings.NewReader(bad), "resolute", func(string, Info, []Entry) {}); err == nil {
			t.Error("no error for a broken list")
		}
	}
}

func TestMatch(t *testing.T) {
	kernel := func(rel, ver string) Package {
		return Package{Name: "linux-image-" + rel, Version: ver, Source: "linux-signed-amd64", SourceVersion: "9.9+1"}
	}
	hosts := []Host{
		{ID: "old", Release: "trixie", Kernel: "6.12.57+deb13-amd64", Packages: []Package{
			{Name: "libssl3t64", Version: "3.5.1-1", Source: "openssl"}, kernel("6.12.57+deb13-amd64", "6.12.57-1")}},
		{ID: "restart", Release: "trixie", Kernel: "6.12.57+deb13-amd64", Packages: []Package{
			{Name: "openssl", Version: "3.5.4-1~deb13u1"}, kernel("6.12.57+deb13-amd64", "6.12.57-1"), kernel("6.12.60+deb13-amd64", "6.12.60-1")}},
		{ID: "ct", Release: "trixie", Container: true, Kernel: "6.12.57+deb13-amd64", Packages: []Package{
			{Name: "linux-libc-dev", Version: "6.12.1-1", Source: "linux"}, kernel("6.12.57+deb13-amd64", "6.12.57-1")}},
		{ID: "other", Release: "bookworm", Packages: []Package{{Name: "openssl", Version: "1"}}},
	}
	m := NewMatcher()
	for _, h := range hosts {
		m.AddHost(h)
	}
	twin := hosts[0]
	twin.ID = "twin"
	m.AddHost(twin)
	for _, e := range collectDebian(t, debianJSON) {
		m.Add(e)
		m.Add(e) // twice changes nothing
	}
	got := map[string]string{}
	_ = m.Found(func(host string, found []Match) error {
		for _, x := range found {
			if x.Host != host {
				t.Errorf("%s listed for %s", x.Host, host)
			}
			if got[x.Host+" "+x.CVE] != "" {
				t.Errorf("%s %s twice", x.Host, x.CVE)
			}
			got[x.Host+" "+x.CVE] = x.State
		}
		return nil
	})
	want := map[string]string{"old CVE-2026-0001": StateFix, "old CVE-2026-0004": StateNone, "old CVE-2026-0005": StateFix,
		"restart CVE-2026-0004": StateNone, "restart CVE-2026-0005": StateRestart,
		"twin CVE-2026-0001": StateFix, "twin CVE-2026-0004": StateNone, "twin CVE-2026-0005": StateFix}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	for in, out := range map[string]string{"linux-signed-amd64": "linux", "linux-signed": "linux", "linux-signed-aws": "linux-aws", "linux-hwe-7.0": "linux-hwe-7.0"} {
		if kernelSource(in) != out {
			t.Errorf("%s: %s", in, kernelSource(in))
		}
	}
}

func TestExploitedAndOpen(t *testing.T) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001","vulnerabilityName":"N","dateAdded":"2026-12-01","shortDescription":"S"},{"cveID":"<x>"}]}`))
	w.Close()
	r, err := Open(&z)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Exploited(r)
	if err != nil || len(k) != 1 || !k["CVE-2026-0001"].Exploited {
		t.Errorf("%v %v", k, err)
	}
	r, _ = Open(strings.NewReader("plain"))
	if b, _ := io.ReadAll(r); string(b) != "plain" {
		t.Errorf("%q", b)
	}
}
