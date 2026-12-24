package httpd

// Milestone 20: inventory. Agents send hardware and installed software
// once a day; the server keeps the latest.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/imageref"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const maxInventoryBody = api.MaxInventoryKB << 10

// inventoryHash identifies an inventory's content, not when it was read.
func inventoryHash(inv api.Inventory) string {
	inv.CollectedAt = time.Time{}
	b, _ := json.Marshal(inv)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Server) handleAgentInventory(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var inv api.Inventory
	if err := json.NewDecoder(r.Body).Decode(&inv); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	if inv.CollectedAt.IsZero() || len(inv.Software) > api.MaxSoftware || len(inv.Hardware.Disks) > 64 || len(inv.Containers) > api.MaxContainers {
		agentError(w, http.StatusBadRequest, "invalid inventory", "")
		return
	}
	for _, sw := range inv.Software {
		if sw.Name == "" || len(sw.Name) > 200 || len(sw.Version) > 100 || len(sw.Publisher) > 200 || len(sw.Source) > 200 || len(sw.SourceVersion) > 100 {
			agentError(w, http.StatusBadRequest, "invalid inventory", "")
			return
		}
	}
	for _, c := range inv.Containers {
		if c.Name == "" || len(c.Name) > 200 || len(c.Image) > 512 || len(c.State) > 40 || len(c.Project) > 200 || len(c.WhyNot) > 300 || len(c.Digests) > 20 ||
			slices.ContainsFunc(c.Digests, func(d string) bool { return !imageref.ValidDigest(d) }) {
			agentError(w, http.StatusBadRequest, "invalid inventory", "")
			return
		}
	}
	if len(inv.ContainersError) > 300 {
		inv.ContainersError = inv.ContainersError[:300]
	}
	if len(inv.Error) > 500 {
		inv.Error = inv.Error[:500]
	}
	changed, err := s.st.SaveInventory(r.Context(), a.ID, inventoryHash(inv), &inv, time.Now())
	if err != nil {
		s.internalError(w, err)
		return
	}
	if changed && inv.Sources {
		if err := s.dropFixedVulns(r.Context(), a.ID, inv.Software); err != nil {
			s.log.Error("vulnerabilities", "agent", a.ID, "err", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRefreshInventory: POST /hosts/{id}/inventory asks the agent for
// its inventory now.
func (s *Server) handleRefreshInventory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + a.ID + "?tab=inventory"
	switch open, err := s.st.HasOpenJob(ctx, a.ID, api.TypeInventory); {
	case err != nil:
		s.pageError(w, r, err)
		return
	case a.Revoked():
		redirectFlash(w, r, back, "The agent is revoked.")
		return
	case a.ScriptsMode == "":
		redirectFlash(w, r, back, "This agent is too old: inventory needs 0.16 or later.")
		return
	case open:
		redirectFlash(w, r, back, "An inventory job is already open.")
		return
	}
	user := sessionFrom(r).Username
	id, err := s.st.QueueJob(ctx, a.ID, api.TypeInventory, nil, user)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "job.queue", a.ID, "type=inventory job="+id, remoteIP(r))
	redirectFlash(w, r, back, "Inventory requested; it arrives with the agent's next check-in.")
}

// invHost is a row of the Inventory page.
type invHost struct {
	A   *store.Agent
	Inv *store.Inventory
}

// softHit is a program found on some hosts.
type softHit struct {
	Name, Version, Publisher string
	Hosts                    []*store.Agent
}

const maxSoftHits = 1000

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 100 {
		q = q[:100]
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	invs, err := s.st.ListInventory(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	byID := map[string]*store.Agent{}
	var hosts []invHost
	words := strings.Fields(strings.ToLower(q))
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		byID[a.ID] = a
		inv := invs[a.ID]
		if len(words) > 0 {
			hay := strings.ToLower(a.Hostname)
			if inv != nil {
				h := inv.Hardware
				hay += " " + strings.ToLower(strings.Join([]string{h.Vendor, h.Model, h.Serial, h.CPU, h.BIOS}, " "))
				for _, d := range h.Disks {
					hay += " " + strings.ToLower(d.Model+" "+d.Serial)
				}
			}
			if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(hay, w) }) {
				hosts = append(hosts, invHost{a, inv})
			}
			continue
		}
		hosts = append(hosts, invHost{a, inv})
	}
	var hits []softHit
	more := false
	if q != "" {
		rows, err := s.st.Software(ctx, "", q, maxSoftHits+1)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if len(rows) > maxSoftHits {
			rows, more = rows[:maxSoftHits], true
		}
		for _, row := range rows {
			a := byID[row.AgentID]
			if a == nil {
				continue
			}
			if n := len(hits); n > 0 && hits[n-1].Name == row.Name && hits[n-1].Version == row.Version {
				hits[n-1].Hosts = append(hits[n-1].Hosts, a)
				continue
			}
			hits = append(hits, softHit{Name: row.Name, Version: row.Version, Publisher: row.Publisher, Hosts: []*store.Agent{a}})
		}
	}
	p := s.basePage(r, "inventory")
	p.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "inventory", "", struct {
		page
		Q     string
		Hosts []invHost
		Hits  []softHit
		More  bool
	}{p, q, hosts, hits, more})
}
