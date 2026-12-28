package httpd

import (
	"cmp"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/web"
)

// attention is one tag in the hosts list's "Needs attention" column.
type attention struct {
	Text, Title, Link string
	Bad               bool
}

// fullPct is when RAM or the disk counts as full.
const fullPct = 90

// hostAttention lists what needs attention on a host. Pending updates have
// their own column.
func hostAttention(v hostView) []attention {
	a := v.A
	if a.Revoked() {
		return nil
	}
	var out []attention
	page := "/hosts/" + a.ID
	add := func(bad bool, text, title, link string) { out = append(out, attention{text, title, link, bad}) }
	switch v.Status {
	case "offline":
		add(true, "offline, seen "+web.Ago(a.LastSeen), v.Waits, page)
	case "never", "expired":
		add(true, v.StatusText, "", page+"?tab=agent")
	}
	if v.UpdateRequired {
		add(true, "agent update required", "it gets only agent updates until then", page+"?tab=agent")
	}
	if v.CertWarn && v.Status != "expired" {
		add(false, "certificate "+web.Until(a.CertNotAfter), "the agent's certificate expires soon", page+"?tab=agent")
	}
	if sc := v.Scan; sc != nil {
		switch {
		case sc.Error != "":
			add(false, "scan failed", sc.Error, page)
		case v.ScanStale:
			add(false, "old scan", "last successful scan "+web.Ago(sc.ScannedAt), page)
		}
		if sc.RebootRequired {
			add(false, "reboot", strings.Join(sc.RebootReasons, "; "), page)
		}
	}
	if v.ClockSkew() {
		add(false, "clock "+clockText(a.ClockOffset), v.ClockHint(), page+"?tab=agent")
	}
	if p := web.Pct(a.MemTotalKB, a.MemAvailKB); p >= fullPct {
		add(false, "RAM "+strconv.Itoa(p)+"%", "", page)
	}
	if p := web.Pct(a.DiskTotalKB, a.DiskAvailKB); p >= fullPct {
		add(false, "disk "+strconv.Itoa(p)+"%", "", page)
	}
	switch {
	case v.Upgrading:
		add(false, "upgrading", "a release upgrade is under way", page+"/release")
	case v.ReleaseTo != "":
		add(false, "upgrade available", v.ReleaseTo+" is available", page+"/release")
	}
	return out
}

// hostsQuery is what the hosts list shows, as kept in its address.
type hostsQuery struct {
	Show   string // a hostFilters key
	Q      string
	Sort   string // a hostSorts key, "-" in front: descending
	Page   int    // 0 and 1: the first
	Tenant int64  // the choice; 0: all
	Many   bool   // more hosts on a page, to select them all at once
}

const (
	hostsPerPage = 200
	hostsMany    = 1000 // with Many; a bulk action takes maxBulk
)

// cut returns the page of the matching hosts that is asked for.
func (q hostsQuery) cut(hosts []hostView) ([]hostView, pager) {
	size := hostsPerPage
	if q.Many {
		size = hostsMany
	}
	return cut(hosts, q.Page, size, func(n int) string { q.Page = n; return q.URL() })
}

// Size is the address with the other page size.
func (q hostsQuery) Size(many bool) string { q.Many, q.Page = many, 0; return q.URL() }

type hostFilter struct {
	Key, Label string
	Match      func(hostView) bool
	Count      int
}

func hostFilters() []hostFilter {
	live := func(v hostView) bool { return !v.A.Revoked() }
	return []hostFilter{
		{Key: "", Label: "All", Match: func(hostView) bool { return true }},
		{Key: "attention", Label: "Needs attention", Match: func(v hostView) bool { return len(v.Attention) > 0 }},
		{Key: "security", Label: "Security updates", Match: func(v hostView) bool { return live(v) && v.Scan != nil && v.Scan.Security > 0 }},
		{Key: "reboot", Label: "Reboot", Match: func(v hostView) bool { return live(v) && v.Scan != nil && v.Scan.RebootRequired }},
		{Key: "offline", Label: "Offline", Match: func(v hostView) bool { return live(v) && v.Status != "online" }},
		{Key: "revoked", Label: "Revoked", Match: func(v hostView) bool { return !live(v) }},
	}
}

func text(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) }

// hostSorts order two hosts, smallest first. Desc: the first click shows
// the largest first.
var hostSorts = map[string]struct {
	Desc bool
	Cmp  func(a, b hostView) int
}{
	"host": {Cmp: func(a, b hostView) int { return text(a.A.Hostname, b.A.Hostname) }},
	"os":   {Cmp: func(a, b hostView) int { return text(a.A.OSPretty, b.A.OSPretty) }},
	"updates": {Desc: true, Cmp: func(a, b hostView) int {
		n := func(v hostView) (s, p int) {
			if v.Scan == nil {
				return -1, -1
			}
			return v.Scan.Security, v.Scan.Pending
		}
		as, ap := n(a)
		bs, bp := n(b)
		return cmp.Or(cmp.Compare(as, bs), cmp.Compare(ap, bp))
	}},
	"attention": {Desc: true, Cmp: func(a, b hostView) int {
		n := func(v hostView) (n int) {
			for _, t := range v.Attention {
				n++
				if t.Bad {
					n += 100
				}
			}
			return n
		}
		return cmp.Compare(n(a), n(b))
	}},
	"group": {Cmp: func(a, b hostView) int { return text(a.A.GroupName, b.A.GroupName) }},
	"ip": {Cmp: func(a, b hostView) int {
		x, _ := netip.ParseAddr(a.IP)
		y, _ := netip.ParseAddr(b.IP)
		return x.Compare(y)
	}},
	"ram": {Desc: true, Cmp: func(a, b hostView) int {
		return cmp.Compare(web.Pct(a.A.MemTotalKB, a.A.MemAvailKB), web.Pct(b.A.MemTotalKB, b.A.MemAvailKB))
	}},
	"disk": {Desc: true, Cmp: func(a, b hostView) int {
		return cmp.Compare(web.Pct(a.A.DiskTotalKB, a.A.DiskAvailKB), web.Pct(b.A.DiskTotalKB, b.A.DiskAvailKB))
	}},
}

// parseHostsQuery takes only what the list knows; anything else is the
// default.
func parseHostsQuery(v url.Values) hostsQuery {
	q := hostsQuery{Q: strings.TrimSpace(v.Get("q"))}
	if r := []rune(q.Q); len(r) > 100 {
		q.Q = string(r[:100])
	}
	q.Q = strings.ToValidUTF8(q.Q, "")
	for _, f := range hostFilters() {
		if f.Key == v.Get("show") {
			q.Show = f.Key
		}
	}
	if s := v.Get("sort"); s != "host" {
		if _, ok := hostSorts[strings.TrimPrefix(s, "-")]; ok {
			q.Sort = s
		}
	}
	q.Tenant, _ = strconv.ParseInt(v.Get("tenant"), 10, 64)
	q.Tenant = max(0, q.Tenant)
	q.Page, _ = strconv.Atoi(v.Get("page"))
	q.Page = max(0, min(q.Page, 1_000_000))
	q.Many = v.Get("per") == strconv.Itoa(hostsMany)
	return q
}

// URL is the list's address with this query.
func (q hostsQuery) URL() string {
	v := url.Values{}
	for k, s := range map[string]string{"show": q.Show, "q": q.Q, "sort": q.Sort} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Many {
		v.Set("per", strconv.Itoa(hostsMany))
	}
	if q.Tenant != 0 {
		v.Set("tenant", strconv.FormatInt(q.Tenant, 10))
	}
	return pageLink("/hosts", v, q.Page)
}

// Filter is the address with another filter.
func (q hostsQuery) Filter(show string) string { q.Show, q.Page = show, 0; return q.URL() }

// SortBy is where a column's heading leads: it sorts by the column, or
// turns the order around.
func (q hostsQuery) SortBy(key string) string {
	first, other := key, "-"+key
	if hostSorts[key].Desc {
		first, other = other, first
	}
	if q.current() == first {
		first = other
	}
	q.Sort, q.Page = first, 0
	if first == "host" {
		q.Sort = ""
	}
	return q.URL()
}

func (q hostsQuery) current() string { return cmp.Or(q.Sort, "host") }

// Order is a column's aria-sort.
func (q hostsQuery) Order(key string) string {
	switch q.current() {
	case key:
		return "ascending"
	case "-" + key:
		return "descending"
	}
	return "none"
}

// matches reports whether every word of the search is somewhere in what the
// list or the host's page shows.
func (q hostsQuery) matches(v hostView) bool {
	a := v.A
	hay := strings.ToLower(strings.Join([]string{a.Hostname, a.ID, a.OSPretty, a.Kernel, a.GroupName, a.LastIP, strings.Join(a.IPs, " "), strings.Join(a.MACs, " "), a.AgentVersion, a.LastTransport}, "\n"))
	for _, w := range strings.Fields(strings.ToLower(q.Q)) {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// apply filters and sorts hosts, which come sorted by name with the revoked
// ones last; those stay last. The filters' counts are of all hosts.
func (q hostsQuery) apply(hosts []hostView) ([]hostView, []hostFilter) {
	filters := hostFilters()
	var out []hostView
	for _, v := range hosts {
		for i := range filters {
			if filters[i].Match(v) {
				filters[i].Count++
				if filters[i].Key == q.Show && q.matches(v) {
					out = append(out, v)
				}
			}
		}
	}
	key, desc := strings.CutPrefix(q.current(), "-")
	slices.SortStableFunc(out, func(a, b hostView) int {
		if x, y := a.A.Revoked(), b.A.Revoked(); x != y {
			if x {
				return 1
			}
			return -1
		}
		n := hostSorts[key].Cmp(a, b)
		if desc {
			return -n
		}
		return n
	})
	if n := len(filters) - 1; filters[n].Count == 0 && q.Show != filters[n].Key {
		filters = filters[:n] // revoked
	}
	return out, filters
}

// listIP is the address to show: what the agent connects from on the LAN,
// its own first address when it comes through the tunnel.
func listIP(v hostView) string {
	if (v.A.LastTransport == api.TransportTunnel || v.A.LastIP == "") && len(v.A.IPs) > 0 {
		return v.A.IPs[0]
	}
	return v.A.LastIP
}

// hostsBack is where a bulk action returns to: the list as it was.
func hostsBack(r *http.Request) string {
	v, _ := url.ParseQuery(strings.TrimPrefix(r.PostForm.Get("query"), "?"))
	return parseHostsQuery(v).URL()
}
