package httpd

// Which tenant a request is about. With one tenant on the server, or a login
// that sees only one, none of this shows.
//
//   - A page about one thing, and every button on it, works as the tenant
//     of that thing (whose).
//   - A list shows all that the login may see, or one tenant's: ?tenant=3.
//   - Something new needs to know for whom it is (needsTenant): its form
//     carries the tenant.

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// whose says, for the start of a path, what the ID in it is: the table and
// the name of the ID. The longest start counts.
var whose = []struct{ path, table, id string }{
	{"/hosts/{id}", "agents", "id"},
	{"/approvals/{id}", "agents", "id"},
	{"/approvals/group/{gid}", "groups", "gid"},
	{"/policies/{gid}", "groups", "gid"},
	{"/groups/{gid}", "groups", "gid"},
	{"/jobs/{id}", "jobs", "id"},
	{"/runs/{id}", "runs", "id"},
	{"/scripts/{sid}", "scripts", "sid"},
	{"/scripts/runs/{rid}", "script_runs", "rid"},
	{"/console/{id}", "console_sessions", "id"},
	{"/consoles/{id}", "console_sessions", "id"},
	{"/devices/{id}", "devices", "id"},
	{"/maintenance/{id}", "maintenance", "id"},
	{"/cluster/{id}", "clusters", "id"},
	{"/enroll/tokens/{id}", "enroll_tokens", "id"},
}

// needsTenant are the pages and buttons for something new.
var needsTenant = map[string]bool{
	"GET /devices/new": true, "POST /devices": true,
	"GET /scripts/new": true, "POST /scripts/new": true,
	"GET /maintenance/new": true, "POST /maintenance": true, "POST /maintenance/now": true,
	"GET /enroll": true, "POST /enroll/tokens": true,
	"GET /settings/proxmox": true, "POST /settings/proxmox": true,
	"POST /groups": true,
}

const allTenants = "all" // the choice

// tenantOfPath is the tenant of the thing in the address; found is false if
// the address names none, or one that isn't there.
func (s *Server) tenantOfPath(r *http.Request) (id int64, found bool, err error) {
	table, value := "", ""
	switch {
	case r.Pattern == "GET /maintenance/new" || r.Pattern == "POST /maintenance/now":
		// Its button is on the page of a host or a device.
		for _, k := range [][2]string{{"agents", "id"}, {"agents", "host"}, {"devices", "device"}} {
			if v := r.FormValue(k[1]); v != "" {
				table, value = k[0], v
				break
			}
		}
	default:
		var name string
		table, name = pathThing(r.Pattern)
		value = r.PathValue(name)
	}
	if table == "" {
		return 0, false, nil
	}
	id, err = s.st.TenantOf(serverWork(r.Context()), table, value)
	if errors.Is(err, store.ErrNotFound) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// asked is the tenant that a list or a form names.
func asked(r *http.Request) string {
	if r.Method == http.MethodPost {
		return r.PostFormValue("tenant")
	}
	return r.URL.Query().Get("tenant")
}

// about limits a request to one of the tenants that the login may see, if it
// is about one. It returns 0 if not; answered means that the request got its
// answer here.
func (s *Server) about(w http.ResponseWriter, r *http.Request, si *sessInfo) (one int64, answered bool) {
	if len(si.tenants) < 2 {
		return 0, false
	}
	has := func(id int64) bool {
		return slices.ContainsFunc(si.tenants, func(t store.Tenant) bool { return t.ID == id })
	}
	t, found, err := s.tenantOfPath(r)
	if err != nil {
		s.pageError(w, r, err)
		return 0, true
	}
	if found {
		if !has(t) {
			t = 0 // the page won't find it
		}
		return t, false
	}
	want := asked(r)
	if id, err := strconv.ParseInt(want, 10, 64); err == nil && has(id) {
		return id, false
	}
	if needsTenant[r.Pattern] {
		s.whichTenant(w, r, *si, want != "" && want != allTenants)
		return 0, true
	}
	return 0, false
}

// whichTenant asks for whom something new is.
func (s *Server) whichTenant(w http.ResponseWriter, r *http.Request, si sessInfo, wrong bool) {
	r = withSession(r, si)
	d := struct {
		page
		Here string
		List []store.Tenant
	}{page: s.basePage(r, ""), Here: r.URL.Path, List: si.tenants}
	d.Choice = nil // it would look as if one was chosen
	code := http.StatusOK
	if r.Method == http.MethodPost {
		code, d.Here = http.StatusBadRequest, ""
		d.Error = "Nothing was saved: for which tenant?"
		if u, err := url.Parse(r.Referer()); err == nil && needsTenant["GET "+u.Path] {
			d.Here = u.Path
		}
	} else if wrong {
		code, d.Error = http.StatusNotFound, "There is no such tenant, or your role there doesn't allow this."
	}
	s.ui.Render(w, code, "whichtenant", "", d)
}

// --- what the pages ask ---

// tenantChoice is an entry of the choice at the top.
type tenantChoice struct {
	Value, Name string
	On          bool
}

// tenants fills in what a page shows about tenants.
func (p *page) tenants(r *http.Request, si sessInfo) {
	p.names = map[int64]string{}
	for _, t := range si.tenants {
		p.names[t.ID] = t.Name
	}
	if len(si.tenants) < 2 {
		return
	}
	p.TenantID, p.Tenant, p.Several, p.all = si.one, p.names[si.one], true, si.tenants
	if thing, _ := pathThing(r.Pattern); thing != "" || r.Method != http.MethodGet || si.right == rightServer || si.right == rightOwn {
		return
	}
	if !needsTenant[r.Pattern] {
		p.Choice = append(p.Choice, tenantChoice{allTenants, "All tenants", si.one == 0})
	}
	for _, t := range si.tenants {
		p.Choice = append(p.Choice, tenantChoice{strconv.FormatInt(t.ID, 10), t.Name, t.ID == si.one})
	}
}

// pathThing is the table of the one thing that a page is about, and what its
// ID is called in the pattern; "" for a list.
func pathThing(pattern string) (table, id string) {
	_, path, _ := strings.Cut(pattern, " ")
	best := 0
	for _, x := range whose {
		if (path == x.path || strings.HasPrefix(path, x.path+"/")) && len(x.path) > best {
			best, table, id = len(x.path), x.table, x.id
		}
	}
	return table, id
}

// Whose is the name of a tenant beside something in a list of several
// tenants' things, else "".
func (p page) Whose(tenant int64) string {
	if p.Several && p.TenantID == 0 {
		return p.names[tenant]
	}
	return ""
}

// Label is a name with its tenant, where Whose has one: for choices.
func (p page) Label(name string, tenant int64) string {
	if t := p.Whose(tenant); t != "" {
		return name + " (" + t + ")"
	}
	return name
}

// withTenant adds the choice to a list's address.
func withTenant(href string, id int64) string {
	if id == 0 {
		return href
	}
	sep := "?"
	if strings.Contains(href, "?") {
		sep = "&"
	}
	return href + sep + "tenant=" + strconv.FormatInt(id, 10)
}

// keepTenant makes a link of the menu keep the choice, if it leads to a list
// of the tenants' things.
func (s *Server) keepTenant(l *navItem, p page) {
	if s.rightOf(l.Href) == rightServer {
		return
	}
	l.List = true
	if len(p.Choice) > 0 {
		l.Href = withTenant(l.Href, p.TenantID)
	}
}

// Here is a list's address with the choice made on this page.
func (p page) Here(href string) string {
	if len(p.Choice) == 0 {
		return href
	}
	return withTenant(href, p.TenantID)
}

// chosen is the tenant that the login chose for a list, 0 if it didn't or
// has no choice.
func (si sessInfo) chosen() int64 {
	if len(si.tenants) < 2 {
		return 0
	}
	return si.one
}

// oneTenant returns the tenant whose all these hosts are, 0 if there is no
// choice of tenants anyway; ok is false if they are several's.
func (s *Server) oneTenant(r *http.Request, ids []string) (id int64, ok bool, err error) {
	if len(sessionFrom(r).tenants) < 2 {
		return 0, true, nil
	}
	for _, h := range ids {
		switch t, err := s.st.TenantOf(r.Context(), "agents", h); {
		case errors.Is(err, store.ErrNotFound): // it isn't shown there either
		case err != nil:
			return 0, false, err
		case id != 0 && t != id:
			return 0, false, nil
		default:
			id = t
		}
	}
	return id, true, nil
}
