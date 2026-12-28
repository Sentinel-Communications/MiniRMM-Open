package httpd

// Who may do what: the roles, their rights, and what the pages ask about
// them. Hiding a button is only for looks; require and limit (routes.go)
// decide.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// roleKind is a role that a server admin can give.
type roleKind struct {
	ID, Name, About string
	rights          []right
	// Extras: consoles and scripts can be added, for each person apart.
	// They are root on the hosts, so no role has them without saying so.
	Extras bool
}

var roleKinds = []roleKind{
	{ID: store.RoleAdmin, Name: "Server admin", About: "everything, users and server settings included",
		rights: []right{rightSee, rightPatch, rightConsole, rightScripts, rightManage, rightUpgrade, rightUsers, rightServer}},
	{ID: store.RoleManager, Name: "Manager", About: "patches and restarts; enrolls and removes hosts; groups, policies, devices, maintenance, Proxmox, release upgrades; sees the audit log",
		rights: []right{rightSee, rightPatch, rightManage, rightUpgrade, rightUsers}, Extras: true},
	{ID: store.RoleTechnician, Name: "Technician", About: "scans, approves, patches, restarts and updates containers; changes no settings",
		rights: []right{rightSee, rightPatch}, Extras: true},
	{ID: store.RoleViewer, Name: "Viewer", About: "sees hosts, updates, jobs, alerts and reports; changes nothing",
		rights: []right{rightSee}},
}

// allRights are those a page can ask about.
var allRights = roleKinds[0].rights

func roleKindOf(id string) *roleKind {
	for i := range roleKinds {
		if roleKinds[i].ID == id {
			return &roleKinds[i]
		}
	}
	return nil
}

// gives reports whether a role has a right. One that isn't known has none.
func gives(x store.Role, want right) bool {
	k := roleKindOf(x.Name)
	switch {
	case k == nil:
		return false
	case k.Extras && want == rightConsole:
		return x.Console
	case k.Extras && want == rightScripts:
		return x.Scripts
	}
	return slices.Contains(k.rights, want)
}

// RoleText names somebody's roles, for reading.
func RoleText(have []store.Role) string {
	var l []string
	for _, x := range have {
		t := x.Name
		if k := roleKindOf(x.Name); k != nil {
			t = k.Name
		}
		if x.Console {
			t += " + consoles"
		}
		if x.Scripts {
			t += " + scripts"
		}
		l = append(l, t)
	}
	if len(l) == 0 {
		return "no role"
	}
	return strings.Join(l, ", ")
}

// roleFromForm reads the fields of the "rolefields" template.
func roleFromForm(r *http.Request) (x store.Role, problem string) {
	tenants := sessionFrom(r).tenants
	k := roleKindOf(r.PostFormValue("role"))
	if k == nil {
		return x, "Choose a role."
	}
	x = store.Role{Name: k.ID, Console: r.PostFormValue("console") == "1", Scripts: r.PostFormValue("scripts") == "1"}
	switch {
	case k.ID == store.RoleAdmin:
		return store.Role{Name: k.ID}, "" // has both anyway
	case !k.Extras && (x.Console || x.Scripts):
		return x, "A " + strings.ToLower(k.Name) + " changes nothing, so consoles and scripts can't be ticked."
	}
	if len(tenants) == 1 {
		x.Tenant = tenants[0].ID
		return x, ""
	}
	at := r.PostFormValue("tenant")
	if at == everyTenant {
		return x, ""
	}
	for _, t := range tenants {
		if strconv.FormatInt(t.ID, 10) == at {
			x.Tenant = t.ID
			return x, ""
		}
	}
	return x, "Choose at which tenant."
}

// roleForm is what the "rolefields" template shows.
type roleForm struct {
	Kinds   []roleKind
	Now     store.Role
	Tenants []store.Tenant // to choose from, if there are several
}

const everyTenant = "0" // in the form

func newRoleForm(r *http.Request, now store.Role) roleForm {
	f := roleForm{Kinds: roleKinds, Now: now}
	if l := sessionFrom(r).tenants; len(l) > 1 {
		f.Tenants = l
	}
	return f
}

// RolesAt is RoleText with the tenants, if there are several.
func RolesAt(have []store.Role, tenants []store.Tenant) string {
	if len(tenants) < 2 || len(have) == 0 {
		return RoleText(have)
	}
	var l []string
	for _, x := range have {
		l = append(l, RoleText([]store.Role{x})+roleWhere(x, tenants))
	}
	return strings.Join(l, ", ")
}

func roleWhere(x store.Role, tenants []store.Tenant) string {
	if x.Name == store.RoleAdmin {
		return ""
	}
	if x.Tenant == 0 {
		return " at every tenant"
	}
	for _, t := range tenants {
		if t.ID == x.Tenant {
			return " at " + t.Name
		}
	}
	return " at a deleted tenant"
}

// Can reports whether the login has a right, for the pages. A right that
// doesn't exist is a mistake in a page, and an error.
func (p page) Can(want string) (bool, error) {
	if !slices.Contains(allRights, right(want)) {
		return false, fmt.Errorf("no right %q", want)
	}
	return can(p.roles, right(want)), nil
}

func can(have []store.Role, want right) bool {
	return slices.ContainsFunc(have, func(x store.Role) bool { return (x.Tenant == 0) == (x.Name == store.RoleAdmin) && gives(x, want) })
}

// May reports whether the login may open a page of the dashboard.
func (p page) May(href string) bool { return p.may != nil && p.may(href) }

// mayOpen is May for a request's login: what the list of routes says.
func (s *Server) mayOpen(have []store.Role, href string) bool {
	switch want := s.rightOf(href); want {
	case "":
		return false
	case rightOpen, rightOwn:
		return true
	default:
		return can(have, want)
	}
}

// rightOf is the right that a page needs, "" if there is no such page.
func (s *Server) rightOf(href string) right {
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	s.routesOnce.Do(func() {
		s.routeMux, s.routeRight = http.NewServeMux(), map[string]right{}
		for _, x := range s.adminRoutes() {
			s.routeMux.Handle(x.pattern, x.handler)
			s.routeRight[x.pattern] = x.right
		}
	})
	_, pattern := s.routeMux.Handler(&http.Request{Method: http.MethodGet, URL: &url.URL{Path: u.Path}})
	return s.routeRight[pattern]
}

// jobRight is what a type of job takes, beyond seeing its host: to stop it
// before it starts, and for a script to see its output too.
func jobRight(typ string) right {
	switch {
	case typ == api.TypeScript:
		return rightScripts
	case typ == typeUpdateAgent:
		return rightServer
	case typ == typeRelPrecheck, typ == typeRelUpgrade, strings.HasPrefix(typ, "pve-"):
		return rightUpgrade
	}
	return rightPatch
}

// forbidden answers somebody whose role lacks the right for a page.
func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	s.ui.Render(w, http.StatusForbidden, "error", "", struct {
		page
		Title, Message string
	}{s.basePage(r, ""), "Not allowed", "Your account may not do this. A server admin can change its role under Settings, Users."})
}

// --- the pages about users ---

type usersData struct {
	page
	Users    []userRow
	NewLink  string
	LinkFor  string
	LinkKind string
	Role     roleForm // of a new account
	NewName  string
}

type userRow struct {
	*store.User
	Role, Path string
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, code int, d usersData) {
	users, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	tenants := sessionFrom(r).tenants
	for _, u := range users {
		d.Users = append(d.Users, userRow{u, RolesAt(u.Roles, tenants), userPath(u.Username)})
	}
	flash, problem := d.Flash, d.Error
	d.page = s.basePage(r, "users")
	d.Flash, d.Error = flash, problem
	if d.Flash == "" {
		d.Flash = r.URL.Query().Get("flash")
	}
	d.Role = newRoleForm(r, d.Role.Now)
	s.ui.Render(w, code, "users", "", d)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.usersPage(w, r, http.StatusOK, usersData{})
}

type userData struct {
	page
	U              *store.User
	Role           roleForm
	RoleText, Path string
	Self           bool
	At             []roleAt // with several tenants
}

// roleAt is one of somebody's roles.
type roleAt struct {
	Tenant      int64
	Name, Where string
}

// handleUser: GET /users/{name}.
func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.st.GetUserRoles(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := userData{page: s.basePage(r, "users"), U: u, Role: newRoleForm(r, store.Role{}), RoleText: RolesAt(u.Roles, sessionFrom(r).tenants), Path: userPath(u.Username), Self: u.Username == sessionFrom(r).Username}
	d.Flash = r.URL.Query().Get("flash")
	if len(d.Role.Tenants) > 0 {
		for _, x := range u.Roles {
			d.At = append(d.At, roleAt{x.Tenant, RoleText([]store.Role{x}), strings.TrimPrefix(roleWhere(x, d.Role.Tenants), " at ")})
		}
	} else if len(u.Roles) > 0 {
		d.Role.Now = u.Roles[0]
	}
	s.ui.Render(w, http.StatusOK, "user", "", d)
}

func userPath(name string) string { return "/users/" + url.PathEscape(name) }

// handleSetRole: POST /users/{name}/role. It counts at once: every request
// looks up the roles, and open consoles do so every few seconds.
func (s *Server) handleSetRole(w http.ResponseWriter, r *http.Request) {
	ctx, si, name := r.Context(), sessionFrom(r), r.PathValue("name")
	u, err := s.st.GetUserRoles(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := userPath(name)
	if r.PostFormValue("action") == "drop" {
		s.dropRole(w, r, u)
		return
	}
	role, problem := roleFromForm(r)
	was, now := RolesAt(u.Roles, si.tenants), RolesAt([]store.Role{role}, si.tenants)
	switch {
	case name == si.Username:
		problem = "You can't change your own role: another server admin has to."
	case problem == "" && slices.Contains(u.Roles, role):
		redirectFlash(w, r, back, "No changes.")
		return
	}
	if problem != "" {
		redirectFlash(w, r, back, "Not changed. "+problem)
		return
	}
	if !s.needCode(w, r, "user.role", "", back) {
		return
	}
	switch err := s.st.SetRole(ctx, name, role); {
	case errors.Is(err, store.ErrLastAdmin):
		redirectFlash(w, r, back, "Not changed. This is the last server admin.")
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	s.log.Info("role changed", "user", name, "from", was, "to", now, "by", si.Username)
	_ = s.st.Audit(ctx, si.Username, "user.role", "", fmt.Sprintf("user=%s from=%q to=%q", name, was, now), remoteIP(r))
	s.adminChanged(r, back, fmt.Sprintf("%s changed the role of %s to %s", si.Username, name, now),
		fmt.Sprintf("%s changed the role of %s from %s to %s, from %s.", si.Username, name, was, now, remoteIP(r)))
	redirectFlash(w, r, back, name+" is now: "+now+".")
}

// dropRole takes away the role that somebody has at one tenant, or at all.
func (s *Server) dropRole(w http.ResponseWriter, r *http.Request, u *store.User) {
	ctx, si, back := r.Context(), sessionFrom(r), userPath(u.Username)
	at, err := strconv.ParseInt(r.PostFormValue("tenant"), 10, 64)
	i := slices.IndexFunc(u.Roles, func(x store.Role) bool { return x.Tenant == at })
	switch {
	case u.Username == si.Username:
		redirectFlash(w, r, back, "Not changed. You can't change your own role: another server admin has to.")
		return
	case err != nil || i < 0:
		redirectFlash(w, r, back, "No changes.")
		return
	}
	if !s.needCode(w, r, "user.role", "", back) {
		return
	}
	what := RolesAt(u.Roles[i:i+1], si.tenants)
	switch err := s.st.DropRole(ctx, u.Username, at); {
	case errors.Is(err, store.ErrLastAdmin):
		redirectFlash(w, r, back, "Not changed. This is the last server admin.")
		return
	case err != nil && !errors.Is(err, store.ErrNotFound):
		s.pageError(w, r, err)
		return
	}
	s.log.Info("role taken away", "user", u.Username, "role", what, "by", si.Username)
	_ = s.st.Audit(ctx, si.Username, "user.role", "", fmt.Sprintf("user=%s dropped=%q", u.Username, what), remoteIP(r))
	s.adminChanged(r, back, fmt.Sprintf("%s took a role away from %s", si.Username, u.Username),
		fmt.Sprintf("%s took away from %s: %s, from %s.", si.Username, u.Username, what, remoteIP(r)))
	redirectFlash(w, r, back, u.Username+" is no longer: "+what+".")
}
