package httpd

// Containers. Agents list what Docker runs on their hosts. When turned on,
// the server asks the registries once a day which image each tag points to
// now, and compares. It only reports; an admin can update a Docker Compose
// project with a button and an authenticator code.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/imageref"
	"github.com/sentinel-communications/minirmm-open/internal/server/registry"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	imageKey     = "images"
	imageEvery   = 24 * time.Hour
	imageRetry   = 6 * time.Hour // after a failure
	maxOwnRegs   = 20
	imagesAtOnce = 200 // in one pass; the rest waits for the next
	imagesPerDay = 300 // lookups for one host
)

// imageGap keeps the registries from being asked in a rush.
var imageGap = time.Second

type imageSettings struct {
	Enabled    bool     `json:"enabled"`
	Registries []string `json:"registries,omitempty"` // besides registry.Known
}

func (s *Server) imageSettings(ctx context.Context) (imageSettings, error) {
	var c imageSettings
	raw, err := s.st.GetSetting(ctx, imageKey)
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	} else if err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(raw), &c)
}

// asks reports whether the server may ask this registry. Image names come
// from the hosts, so only listed ones are asked.
func (c imageSettings) asks(reg string) bool {
	_, ok := registry.Known[reg]
	return ok || slices.Contains(c.Registries, reg)
}

func (s *Server) imageWorker(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for force := false; ; {
		s.safely("container images", func() {
			if err := s.ImagesOnce(ctx, time.Now(), force); err != nil && ctx.Err() == nil {
				s.log.Error("container images", "err", err)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			force = false
		case <-s.imageKick:
			force = true
		}
	}
}

// ImagesOnce asks about the images that are due.
func (s *Server) ImagesOnce(ctx context.Context, now time.Time, force bool) error {
	s.imageMu.Lock()
	defer s.imageMu.Unlock()
	c, err := s.imageSettings(ctx)
	if err != nil || !c.Enabled {
		return err
	}
	list, err := s.st.Containers(ctx, "")
	if err != nil {
		return err
	}
	known, err := s.st.Images(ctx)
	if err != nil {
		return err
	}
	want := map[string]imageref.Ref{}
	hosts := map[string][]string{} // which hosts name the image
	for _, x := range list {
		if r, err := imageref.Parse(x.Image); err == nil && r.Digest == "" && len(x.Digests) > 0 && c.asks(r.Registry) {
			want[r.String()] = r
			hosts[r.String()] = append(hosts[r.String()], x.AgentID)
		}
	}
	for name := range known {
		if _, ok := want[name]; !ok {
			if err := s.st.DeleteImage(ctx, name); err != nil {
				return err
			}
		}
	}
	names := make([]string, 0, len(want))
	for name := range want {
		k, ok := known[name]
		every := imageEvery
		if k.Error != "" {
			every = imageRetry
		}
		if !ok || force || now.Sub(k.CheckedAt) >= every {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	limited := map[string]bool{} // not asked again in this pass
	silent := map[string]int{}
	asked := 0
	for _, name := range names {
		r := want[name]
		// A host that names ever new images, by mistake or on purpose, uses
		// up its own lookups, not everyone's.
		if limited[r.Registry] || !slices.ContainsFunc(hosts[name], s.imageLimit.Allow) {
			continue
		}
		if asked++; asked > imagesAtOnce {
			break
		}
		if asked > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(imageGap):
			}
			// Turned off meanwhile: stop asking.
			if cur, err := s.imageSettings(ctx); err != nil || !cur.Enabled {
				return err
			}
		}
		d, err := s.registry.Digest(ctx, r)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		text := ""
		if err != nil {
			if errors.Is(err, registry.ErrNoAnswer) {
				silent[r.Registry]++ // each one takes up to 30 seconds
			}
			limited[r.Registry] = errors.Is(err, registry.ErrLimited) || silent[r.Registry] > 1
			text = printable(err.Error(), 200)
		}
		if err := s.st.SaveImage(ctx, name, d, text, now); err != nil {
			return err
		}
	}
	return nil
}

// Container image states.
const (
	imgOutdated = "outdated"
	imgCurrent  = "current"
	imgPinned   = "pinned"
	imgLocal    = "local"
	imgUnlisted = "unlisted"
	imgUnknown  = "unknown"
	imgOff      = ""
)

type containerView struct {
	store.ContainerRow
	Status string
	Text   string
	Since  time.Time // the newer image was first seen
}

func (c imageSettings) judge(x store.ContainerRow, known map[string]store.Image) containerView {
	v := containerView{ContainerRow: x}
	set := func(status, text string) containerView { v.Status, v.Text = status, text; return v }
	r, err := imageref.Parse(x.Image)
	switch {
	case !c.Enabled:
		return v
	case err != nil:
		return set(imgUnknown, "its image has no name to look up")
	case r.Digest != "":
		return set(imgPinned, "pinned to one exact image")
	case len(x.Digests) == 0:
		return set(imgLocal, "built on the host, or not from a registry")
	case !c.asks(r.Registry):
		return set(imgUnlisted, r.Registry+" isn't in the list of registries to ask")
	}
	k, ok := known[r.String()]
	switch {
	case !ok:
		return set(imgUnknown, "not checked yet")
	case k.Digest == "":
		return set(imgUnknown, k.Error)
	case slices.Contains(x.Digests, k.Digest):
		return set(imgCurrent, "up to date")
	}
	v.Since = k.DigestAt
	return set(imgOutdated, "newer image available")
}

func (s *Server) containerViews(ctx context.Context, agentID string) (imageSettings, []containerView, error) {
	c, err := s.imageSettings(ctx)
	if err != nil {
		return c, nil, err
	}
	list, err := s.st.Containers(ctx, agentID)
	if err != nil {
		return c, nil, err
	}
	known, err := s.st.Images(ctx)
	if err != nil {
		return c, nil, err
	}
	out := make([]containerView, len(list))
	for i, x := range list {
		out[i] = c.judge(x, known)
	}
	return c, out, nil
}

// outdatedContainers counts them for the weekly report; n is -1 when the
// check is off.
func (s *Server) outdatedContainers(ctx context.Context) (n, hosts int, err error) {
	c, l, err := s.containerViews(ctx, "")
	if err != nil || !c.Enabled {
		return -1, 0, err
	}
	on := map[string]bool{}
	for _, x := range l {
		if x.Status == imgOutdated {
			n++
			on[x.AgentID] = true
		}
	}
	return n, len(on), nil
}

// containerGroup is a Compose project, or the containers without one.
type containerGroup struct {
	AgentID, Hostname, Project string
	Tenant                     int64
	List                       []containerView
	Outdated                   int
	CanUpdate                  bool
	WhyNot                     string
}

func groupContainers(l []containerView) []containerGroup {
	var out []containerGroup
	for _, x := range l {
		if n := len(out); n == 0 || out[n-1].AgentID != x.AgentID || out[n-1].Project != x.Project {
			out = append(out, containerGroup{AgentID: x.AgentID, Hostname: x.Hostname, Tenant: x.Tenant, Project: x.Project, CanUpdate: x.Project != ""})
		}
		g := &out[len(out)-1]
		g.List = append(g.List, x)
		if x.Status == imgOutdated {
			g.Outdated++
		}
		if !x.CanUpdate {
			g.CanUpdate = false
			if g.WhyNot == "" {
				g.WhyNot = x.WhyNot
			}
		}
	}
	return out
}

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, l, err := s.containerViews(ctx, "")
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	invs, err := s.st.ListInventory(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := struct {
		page
		C        imageSettings
		Own      string
		Known    []string
		Groups   []containerGroup
		Pager    pager
		N        int
		Outdated int
		Checked  time.Time
		Errors   []*store.Agent
	}{page: s.basePage(r, "containers"), C: c, Own: strings.Join(c.Registries, "\n"), Groups: groupContainers(l), N: len(l)}
	d.Flash = r.URL.Query().Get("flash")
	for k := range registry.Known {
		d.Known = append(d.Known, k)
	}
	slices.Sort(d.Known)
	for _, g := range d.Groups {
		d.Outdated += g.Outdated
	}
	slices.SortStableFunc(d.Groups, func(a, b containerGroup) int { return min(b.Outdated, 1) - min(a.Outdated, 1) })
	d.Groups, d.Pager = pageOf(r, d.Groups, 100)
	for _, a := range agents {
		if i := invs[a.ID]; i != nil && i.DockerError != "" && !a.Revoked() {
			d.Errors = append(d.Errors, a)
		}
	}
	if known, err := s.st.Images(ctx); err == nil {
		for _, k := range known {
			if k.CheckedAt.After(d.Checked) {
				d.Checked = k.CheckedAt
			}
		}
	}
	s.ui.Render(w, http.StatusOK, "containers", "", d)
}

// handleContainerSettings: POST /containers (enabled and registries, or
// check=1 to check now).
func (s *Server) handleContainerSettings(w http.ResponseWriter, r *http.Request) {
	ctx, user := r.Context(), sessionFrom(r).Username
	kick := func() {
		select {
		case s.imageKick <- struct{}{}:
		default:
		}
	}
	c, err := s.imageSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if r.PostFormValue("check") == "1" {
		if !c.Enabled {
			redirectFlash(w, r, "/containers", "Turn the check on first.")
			return
		}
		_ = s.st.Audit(ctx, user, "containers.check", "", "", remoteIP(r))
		kick()
		redirectFlash(w, r, "/containers", "Checking, about a second per image. Reload the page in a moment.")
		return
	}
	next := imageSettings{Enabled: r.PostFormValue("enabled") == "1"}
	for _, x := range strings.Fields(strings.ToLower(strings.ReplaceAll(r.PostFormValue("registries"), ",", " "))) {
		x = strings.TrimSuffix(strings.TrimPrefix(x, "https://"), "/")
		if !imageref.ValidHost(x) {
			redirectFlash(w, r, "/containers", "Not saved: give your registries as names, such as registry.example.com or registry.lan:5000.")
			return
		}
		if _, ok := registry.Known[x]; !ok && !slices.Contains(next.Registries, x) {
			next.Registries = append(next.Registries, x)
		}
	}
	if len(next.Registries) > maxOwnRegs {
		redirectFlash(w, r, "/containers", fmt.Sprintf("Not saved: at most %d registries of your own.", maxOwnRegs))
		return
	}
	b, _ := json.Marshal(next)
	if err := s.st.SetSetting(ctx, imageKey, string(b)); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "containers.settings", "", fmt.Sprintf("enabled=%s registries=%s", onOff(next.Enabled), strings.Join(next.Registries, ",")), remoteIP(r))
	if !next.Enabled {
		if err := s.st.DeleteImage(ctx, ""); err != nil {
			s.pageError(w, r, err)
			return
		}
		redirectFlash(w, r, "/containers", "The check is off.")
		return
	}
	kick()
	redirectFlash(w, r, "/containers", "Saved. Checking now, about a second per image; reload the page in a moment.")
}

// hostContainers is the host page's Containers tab.
type hostContainers struct {
	Docker   bool
	Error    string
	On       bool
	Outdated int
	Groups   []containerGroup
}

func (s *Server) hostContainers(ctx context.Context, a *store.Agent) (h hostContainers, err error) {
	inv, err := s.st.GetInventory(ctx, a.ID)
	if errors.Is(err, store.ErrNotFound) {
		return h, nil
	} else if err != nil {
		return h, err
	}
	h.Docker, h.Error = inv.Docker, inv.DockerError
	if !h.Docker {
		return h, nil
	}
	c, l, err := s.containerViews(ctx, a.ID)
	h.On, h.Groups = c.Enabled, groupContainers(l)
	for _, g := range h.Groups {
		h.Outdated += g.Outdated
	}
	return h, err
}

// handleUpdateContainers: POST /hosts/{id}/containers (project, code)
// updates one Compose project.
func (s *Server) handleUpdateContainers(w http.ResponseWriter, r *http.Request) {
	ctx, user := r.Context(), sessionFrom(r).Username
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + a.ID + "?tab=containers"
	h, err := s.hostContainers(ctx, a)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	project := r.PostFormValue("project")
	i := slices.IndexFunc(h.Groups, func(g containerGroup) bool { return g.Project != "" && g.Project == project })
	busy, err := s.st.InActiveRun(ctx, a.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	relup, err := s.relupActive(ctx, a.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	open, err := s.st.HasOpenJob(ctx, a.ID, api.TypeContainerUpdate)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	why := ""
	switch {
	case a.Revoked():
		why = "the agent is revoked"
	case i < 0:
		why = "there is no such Compose project on this host"
	case !h.Groups[i].CanUpdate:
		why = h.Groups[i].WhyNot
	case busy || relup:
		why = "the host is being patched or upgraded"
	case open:
		why = "a container update is already queued or running on this host"
	}
	if why != "" {
		redirectFlash(w, r, back, "Not updated: "+why+".")
		return
	}
	if !s.needCode(w, r, "containers.update", a.ID, back) {
		return
	}
	id, err := s.st.QueueOnly(ctx, a.ID, api.TypeContainerUpdate, map[string]string{api.ParamProject: project}, user)
	if errors.Is(err, store.ErrExists) {
		redirectFlash(w, r, back, "Not updated: a container update is already queued or running on this host.")
		return
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "containers.update", a.ID, fmt.Sprintf("project=%s job=%s", project, id), remoteIP(r))
	redirectFlash(w, r, "/jobs/"+id, "Queued; the agent starts at its next check-in.")
}
