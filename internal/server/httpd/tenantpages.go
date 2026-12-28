package httpd

// Settings › Tenants, for server admins: adding, renaming and deleting
// tenants, moving a host to another one, and opening a Proxmox cluster to
// the hosts of others.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const tenantsPath = "/settings/tenants"

func tenantPath(id int64) string { return tenantsPath + "/" + strconv.FormatInt(id, 10) }

type tenantRow struct {
	store.Tenant
	Size      store.TenantSize
	OwnAlerts bool
	Path      string
}

func (s *Server) tenantRows(r *http.Request) ([]tenantRow, error) {
	ctx := r.Context()
	list, err := s.st.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	sizes, err := s.st.TenantSizes(ctx)
	if err != nil {
		return nil, err
	}
	own, err := s.st.TenantSettings(ctx, alertSettingKey)
	if err != nil {
		return nil, err
	}
	var out []tenantRow
	for _, t := range list {
		_, has := own[t.ID]
		out = append(out, tenantRow{t, sizes[t.ID], has, tenantPath(t.ID)})
	}
	return out, nil
}

// handleTenants: GET /settings/tenants.
func (s *Server) handleTenants(w http.ResponseWriter, r *http.Request) {
	rows, err := s.tenantRows(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := struct {
		page
		Rows []tenantRow
	}{s.basePage(r, "settings"), rows}
	d.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "tenants", "", d)
}

// handleTenant: GET /settings/tenants/{tid}.
func (s *Server) handleTenant(w http.ResponseWriter, r *http.Request) {
	rows, err := s.tenantRows(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	i := slices.IndexFunc(rows, func(x tenantRow) bool { return strconv.FormatInt(x.ID, 10) == r.PathValue("tid") })
	if i < 0 {
		s.notFound(w, r)
		return
	}
	type opening struct {
		C         *store.Cluster
		Of        string // the tenant it belongs to
		Snapshots bool
	}
	d := struct {
		page
		T        tenantRow
		Last     bool
		Clusters []*store.Cluster // its own
		Open     []opening        // others' that are open to it
	}{page: s.basePage(r, "settings"), T: rows[i], Last: len(rows) == 1}
	clusters, err := s.st.ListClusters(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	open, err := s.st.Openings(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	for _, c := range clusters {
		if c.Tenant == d.T.ID {
			d.Clusters = append(d.Clusters, c)
		}
		for _, o := range open {
			if o.Cluster == c.ID && o.Tenant == d.T.ID {
				d.Open = append(d.Open, opening{c, d.names[c.Tenant], o.Snapshots})
			}
		}
	}
	d.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "tenant", "", d)
}

// tenantNameFrom reads the name for a tenant.
func tenantNameFrom(r *http.Request) (name, problem string) {
	name = strings.TrimSpace(r.PostFormValue("name"))
	if !groupNameRE.MatchString(name) {
		return name, "Names are 1 to 64 letters, digits, spaces, dots, dashes or underscores."
	}
	return name, ""
}

// handleAddTenant: POST /settings/tenants.
func (s *Server) handleAddTenant(w http.ResponseWriter, r *http.Request) {
	name, problem := tenantNameFrom(r)
	if problem != "" {
		redirectFlash(w, r, tenantsPath, "Not added. "+problem)
		return
	}
	if !s.needCode(w, r, "tenant.add", "", tenantsPath) {
		return
	}
	id, err := s.st.AddTenant(r.Context(), name)
	if errors.Is(err, store.ErrExists) {
		redirectFlash(w, r, tenantsPath, "Not added. There is a tenant with that name.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.tenantChanged(r, "tenant.add", tenantPath(id), "added the tenant "+name, fmt.Sprintf("tenant=%q id=%d", name, id))
	redirectFlash(w, r, tenantPath(id), name+" added. It has a default group and one for Proxmox nodes; enroll its hosts, or move some there.")
}

func (s *Server) tenantChanged(r *http.Request, action, path, what, detail string) {
	user := sessionFrom(r).Username
	s.log.Info(action, "detail", detail, "by", user)
	_ = s.st.Audit(r.Context(), user, action, "", detail, remoteIP(r))
	s.adminChanged(r, path, user+" "+what, user+" "+what+", from "+remoteIP(r)+".")
}

// tenantFromPath is the tenant that a button is about; if there is none, it
// answers.
func (s *Server) tenantFromPath(w http.ResponseWriter, r *http.Request) *store.Tenant {
	id, _ := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	t, err := s.st.GetTenant(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return t
}

// handleRenameTenant: POST /settings/tenants/{tid}.
func (s *Server) handleRenameTenant(w http.ResponseWriter, r *http.Request) {
	t := s.tenantFromPath(w, r)
	if t == nil {
		return
	}
	back := tenantPath(t.ID)
	name, problem := tenantNameFrom(r)
	if problem != "" {
		redirectFlash(w, r, back, "Not renamed. "+problem)
		return
	}
	if name == t.Name {
		redirectFlash(w, r, back, "No changes.")
		return
	}
	switch err := s.st.RenameTenant(r.Context(), t.ID, name); {
	case errors.Is(err, store.ErrExists):
		redirectFlash(w, r, back, "Not renamed. There is a tenant with that name.")
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "tenant.rename", "", fmt.Sprintf("tenant=%d from=%q to=%q", t.ID, t.Name, name), remoteIP(r))
	redirectFlash(w, r, back, "Renamed.")
}

// handleDeleteTenant: POST /settings/tenants/{tid}/delete.
func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request) {
	t := s.tenantFromPath(w, r)
	if t == nil {
		return
	}
	back := tenantPath(t.ID)
	if strings.TrimSpace(r.PostFormValue("confirm")) != t.Name {
		redirectFlash(w, r, back, "Not deleted. Type the tenant's name to confirm.")
		return
	}
	if !s.needCode(w, r, "tenant.delete", "", back) {
		return
	}
	consoles, err := s.st.DeleteTenant(r.Context(), t.ID)
	why := ""
	switch {
	case errors.Is(err, store.ErrHasHosts):
		why = "It has enrolled hosts: move or revoke them first."
	case errors.Is(err, store.ErrLastTenant):
		why = "It is the only tenant."
	case errors.Is(err, store.ErrInRun):
		why = "It has a run going: stop it first."
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	if why != "" {
		redirectFlash(w, r, back, "Not deleted. "+why)
		return
	}
	for _, id := range consoles {
		if err := os.Remove(s.recordingPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Error("deleting a recording", "session", id, "err", err)
		}
	}
	if err := s.sortNodes(r.Context()); err != nil {
		s.log.Error("sorting the node agents", "err", err)
	}
	s.tenantChanged(r, "tenant.delete", tenantsPath, "deleted the tenant "+t.Name, fmt.Sprintf("tenant=%q id=%d recordings=%d", t.Name, t.ID, len(consoles)))
	redirectFlash(w, r, tenantsPath, t.Name+" is deleted, with everything it had.")
}

// OtherTenants are those a host can be moved to from its page.
func (p page) OtherTenants() []store.Tenant {
	var out []store.Tenant
	for _, t := range p.all {
		if t.ID != p.TenantID {
			out = append(out, t)
		}
	}
	return out
}

// handleHostTenant: POST /hosts/{id}/tenant moves a host to another tenant.
func (s *Server) handleHostTenant(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	a, err := s.st.GetAgent(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + id + "?tab=agent"
	want, _ := strconv.ParseInt(r.PostFormValue("tenant"), 10, 64)
	to, err := s.st.GetTenant(ctx, want)
	if errors.Is(err, store.ErrNotFound) {
		redirectFlash(w, r, back, "Not moved: choose a tenant.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	if to.ID == a.Tenant {
		redirectFlash(w, r, back, "No changes.")
		return
	}
	if !s.needCode(w, r, "agent.tenant", id, back) {
		return
	}
	from := s.tenantName(ctx, a.Tenant)
	err = s.st.MoveAgent(ctx, id, to.ID)
	why := ""
	switch {
	case errors.Is(err, store.ErrIsNode):
		why = "a Proxmox node stays with its cluster. Revoke it and enroll it again there"
	case errors.Is(err, store.ErrInRun):
		why = "it is part of a run that is going"
	case errors.Is(err, store.ErrBusy):
		why = "it has a job, a console or a release upgrade open"
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	if why != "" {
		redirectFlash(w, r, back, "Not moved: "+why+".")
		return
	}
	s.layout.Store(nil)
	what := "moved the host " + hostLabel(a) + " from " + from + " to " + to.Name
	_ = s.st.Audit(ctx, sessionFrom(r).Username, "agent.tenant", id, fmt.Sprintf("host=%s from=%q to=%q", hostLabel(a), from, to.Name), remoteIP(r))
	user := sessionFrom(r).Username
	s.adminChanged(r, "/hosts/"+id, user+" "+what, user+" "+what+", from "+remoteIP(r)+". Its jobs, history and alerts went along.")
	redirectFlash(w, r, back, "Moved to "+to.Name+", into its default group.")
}

// --- clusters that are open to others ---

type openingRow struct {
	store.Tenant
	Open, Snapshots bool
}

// openingRows is for the cluster's settings, nil if the login may not
// change that.
func (s *Server) openingRows(r *http.Request, c *store.Cluster) ([]openingRow, error) {
	if !can(sessionFrom(r).Roles, rightServer) {
		return nil, nil
	}
	ctx := serverWork(r.Context())
	list, err := s.st.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	open, err := s.st.Openings(ctx)
	if err != nil {
		return nil, err
	}
	var out []openingRow
	for _, t := range list {
		if t.ID == c.Tenant {
			continue
		}
		row := openingRow{Tenant: t}
		for _, o := range open {
			if o.Cluster == c.ID && o.Tenant == t.ID {
				row.Open, row.Snapshots = true, o.Snapshots
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// handleOpenCluster: POST /cluster/{id}/tenants.
func (s *Server) handleOpenCluster(w http.ResponseWriter, r *http.Request) {
	v := s.clusterFromPath(w, r)
	if v == nil {
		return
	}
	ctx, back := r.Context(), clusterPath(v.C.ID)+"/settings"
	list, err := s.st.ListTenants(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	var open []store.Opening
	var names []string
	for _, t := range list {
		id := strconv.FormatInt(t.ID, 10)
		if t.ID == v.C.Tenant || !slices.Contains(r.PostForm["open"], id) {
			continue
		}
		o := store.Opening{Cluster: v.C.ID, Tenant: t.ID, Snapshots: slices.Contains(r.PostForm["snapshots"], id)}
		open = append(open, o)
		names = append(names, t.Name+map[bool]string{true: " (with snapshots)"}[o.Snapshots])
	}
	if !s.needCode(w, r, "cluster.tenants", "", back) {
		return
	}
	if err := s.st.OpenCluster(ctx, v.C.ID, open); err != nil {
		s.pageError(w, r, err)
		return
	}
	s.layout.Store(nil)
	to := strings.Join(names, ", ")
	if to == "" {
		to = "nobody else"
	}
	s.tenantChanged(r, "cluster.tenants", back, "opened the Proxmox cluster "+v.C.Title()+" to "+to, fmt.Sprintf("cluster=%q open_to=%q", v.C.Title(), to))
	redirectFlash(w, r, back, "Saved. Open to "+to+".")
}
