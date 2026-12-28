package httpd

import "strings"

// navItem is a link in the menu, a tab in a section's tab row, or the
// way back from a page inside a section.
type navItem struct {
	Label, Href string
	On          bool
	List        bool     // the choice of a tenant goes along (tenants.go)
	alt         []string // other paths that are this tab's page
	prefixes    []string // pages inside the tab (detail pages)
}

type navSection struct {
	navItem
	Tabs []navItem
}

// sections is the menu: each section's first tab is where its menu link
// goes. A page is in the tab whose path or prefix matches it best.
func sections() []navSection {
	t := func(label, href string, prefixes ...string) navItem {
		return navItem{Label: label, Href: href, prefixes: append([]string{href + "/"}, prefixes...)}
	}
	return []navSection{
		{navItem{Label: "Hosts", Href: "/hosts"}, []navItem{t("Hosts", "/hosts"), t("Inventory", "/inventory"), t("Vulnerabilities", "/vulns"), t("Containers", "/containers"), t("Enroll", "/enroll")}},
		{navItem{Label: "Devices", Href: "/devices"}, []navItem{t("Devices", "/devices")}},
		{navItem{Label: "Updates", Href: "/approvals"}, []navItem{t("Approvals", "/approvals"), t("Patch runs", "/runs"), t("Policies", "/policies"), t("Agent updates", "/updates")}},
		{navItem{Label: "Jobs", Href: "/jobs"}, []navItem{t("Jobs", "/jobs"), t("Scripts", "/scripts")}},
		{navItem{Label: "Proxmox", Href: "/cluster"}, []navItem{t("Cluster", "/cluster"), t("Guests", "/proxmox")}},
		{navItem{Label: "Alerts", Href: "/alerts"}, []navItem{t("Alerts", "/alerts"), t("Maintenance", "/maintenance")}},
		{navItem{Label: "Settings", Href: "/settings/alerts"}, []navItem{
			t("Alerts", "/settings/alerts"),
			t("Host health", "/settings/health"),
			t("Scripts", "/settings/scripts"),
			{Label: "Remote console", Href: "/settings/console", alt: []string{"/consoles"}, prefixes: []string{"/consoles/"}},
			t("Proxmox", "/settings/proxmox"),
			{Label: "Tunnel", Href: "/settings"},
			t("Users", "/users"),
			t("Tenants", "/settings/tenants"),
			t("Audit", "/audit"),
		}},
	}
}

// pageNav places a page: the menu with its section marked, and either the
// section's tabs (on a tab's own page) or the way back to its tab (on a
// page inside it, like a host or a job). Only what the login may open is in
// it.
func pageNav(path string, may func(href string) bool) (menu []navItem, tabs []navItem, back *navItem) {
	var secs []navSection
	for _, sec := range sections() {
		all := sec.Tabs
		sec.Tabs = nil
		for _, t := range all {
			for _, href := range append([]string{t.Href}, t.alt...) {
				if may(href) {
					t.Href = href
					sec.Tabs = append(sec.Tabs, t)
					break
				}
			}
		}
		if len(sec.Tabs) > 0 {
			sec.Href = sec.Tabs[0].Href
			secs = append(secs, sec)
		}
	}
	best, bestLen, bestSec, exact := -1, 0, -1, false
	for si, sec := range secs {
		for ti, tab := range sec.Tabs {
			if path == tab.Href || contains(tab.alt, path) {
				best, bestSec, exact, bestLen = ti, si, true, 1<<30
			}
			for _, p := range tab.prefixes {
				if strings.HasPrefix(path, p) && len(p) > bestLen {
					best, bestSec, bestLen, exact = ti, si, len(p), false
				}
			}
		}
	}
	for si, sec := range secs {
		it := sec.navItem
		it.On = si == bestSec
		menu = append(menu, it)
	}
	if bestSec < 0 {
		return menu, nil, nil
	}
	sec := secs[bestSec]
	if !exact {
		b := sec.Tabs[best]
		if len(sec.Tabs) > 1 && sec.Tabs[best].Label != sec.Label {
			b.Label = sec.Label + " › " + b.Label
		}
		return menu, nil, &b
	}
	if len(sec.Tabs) > 1 {
		for i, tab := range sec.Tabs {
			tab.On = i == best
			tabs = append(tabs, tab)
		}
	}
	return menu, tabs, nil
}
