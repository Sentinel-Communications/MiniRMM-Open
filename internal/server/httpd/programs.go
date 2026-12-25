package httpd

// Programs on Windows that aren't from Windows Update: their updates come
// with the scan (api.ChannelPrograms) and are installed by winget, in the
// runs of a policy that says so or by hand.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// programRow is a program with an update on the host page.
type programRow struct {
	store.Package
	Skip bool // the group's policy leaves it alone
}

type hostPrograms struct {
	Rows   []programRow
	Policy bool // the group's policy updates programs
}

// splitPrograms takes the programs out of a host's package list.
func splitPrograms(p store.Policy, pkgs []store.Package) ([]store.Package, hostPrograms) {
	h := hostPrograms{Policy: slices.Contains(p.Extras, store.ExtraPrograms)}
	rest := make([]store.Package, 0, len(pkgs))
	for _, pk := range pkgs {
		if pk.Channel == api.ChannelPrograms {
			h.Rows = append(h.Rows, programRow{pk, p.Skips(pk.Name)})
		} else {
			rest = append(rest, pk)
		}
	}
	return rest, h
}

// programParams are the parameters of a job that updates programs: the ones
// in only (JSON), or all that the host's scan found and its group's policy
// doesn't leave alone.
func (s *Server) programParams(ctx context.Context, a *store.Agent, only string) (params map[string]string, refusal string, err error) {
	pkgs, err := s.st.ListPackages(ctx, a.ID)
	if err != nil {
		return nil, "", err
	}
	p, err := s.st.GetPolicy(ctx, a.GroupID)
	if err != nil {
		return nil, "", err
	}
	var chosen []string
	if only != "" {
		if err := json.Unmarshal([]byte(only), &chosen); err != nil {
			return nil, "", err
		}
	}
	_, h := splitPrograms(p, pkgs)
	var ids []string
	for _, r := range h.Rows {
		if only != "" && slices.Contains(chosen, r.Name) || only == "" && !r.Skip {
			ids = append(ids, r.Name)
		}
	}
	switch {
	case len(ids) == 0 && len(h.Rows) > 0 && only == "":
		return nil, "the group's policy leaves alone the programs with updates", nil
	case len(ids) == 0:
		return nil, "its latest scan found no update for " + map[bool]string{true: "a program", false: "these programs"}[only == ""], nil
	}
	b, err := json.Marshal(ids)
	return map[string]string{api.ParamScope: "programs", api.ParamPrograms: string(b)}, "", err
}

// handleHostPrograms: POST /hosts/{id}/programs updates the ticked ones.
func (s *Server) handleHostPrograms(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.st.GetAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = r.ParseForm()
	if len(r.PostForm["program"]) == 0 {
		redirectFlash(w, r, "/hosts/"+id, "Tick at least one program.")
		return
	}
	b, err := json.Marshal(r.PostForm["program"])
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	act, _ := findAction(actPrograms)
	act.Params = map[string]string{api.ParamPrograms: string(b)}
	_, refusal, err := s.queueAction(r.Context(), a, act, sessionFrom(r).Username, remoteIP(r))
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if refusal != "" {
		redirectFlash(w, r, "/hosts/"+id, "Not queued: "+refusal+".")
		return
	}
	redirectFlash(w, r, "/hosts/"+id, act.Label+" queued; the agent runs it at its next check-in.")
}
