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
	x.Tenant = store.DefaultTenant // the only one until step 4 of the plan
	return x, ""
}

// roleForm is what the "rolefields" template shows.
type roleForm struct {
	Kinds []roleKind
	Now   store.Role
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
	u, err := url.Parse(href)
	if err != nil {
		return false
	}
	s.routesOnce.Do(func() {
		s.routeMux, s.routeRight = http.NewServeMux(), map[string]right{}
		for _, x := range s.adminRoutes() {
			s.routeMux.Handle(x.pattern, x.handler)
			s.routeRight[x.pattern] = x.right
		}
	})
	_, pattern := s.routeMux.Handler(&http.Request{Method: http.MethodGet, URL: &url.URL{Path: u.Path}})
	switch want, ok := s.routeRight[pattern]; {
	case !ok:
		return false
	case want == rightOpen || want == rightOwn:
		return true
	default:
		return can(have, want)
	}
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
	for _, u := range users {
		d.Users = append(d.Users, userRow{u, RoleText(u.Roles), userPath(u.Username)})
	}
	flash, problem := d.Flash, d.Error
	d.page = s.basePage(r, "users")
	d.Flash, d.Error = flash, problem
	if d.Flash == "" {
		d.Flash = r.URL.Query().Get("flash")
	}
	d.Role.Kinds = roleKinds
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
	d := userData{page: s.basePage(r, "users"), U: u, Role: roleForm{Kinds: roleKinds}, RoleText: RoleText(u.Roles), Path: userPath(u.Username), Self: u.Username == sessionFrom(r).Username}
	d.Flash = r.URL.Query().Get("flash")
	if len(u.Roles) > 0 {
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
	role, problem := roleFromForm(r)
	was, now := RoleText(u.Roles), RoleText([]store.Role{role})
	switch {
	case name == si.Username:
		problem = "You can't change your own role: another server admin has to."
	case problem == "" && was == now:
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
