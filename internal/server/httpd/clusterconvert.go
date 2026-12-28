package httpd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Up to 0.22 there was one connection to Proxmox, a setting. MiniRMM worked
// with one cluster, or with standalone machines, and only watched the rest.

// oldPVESetting is what matters of that setting. Its token is in the
// database's list of clusters already (migration 23).
type oldPVESetting struct {
	Method        string `json:"method"` // "agent": through node agents
	URL           string `json:"url"`
	KeepDays      int    `json:"retention_days"`
	KeepRelupDays int    `json:"relup_retention_days"`
}

const oldPVESecret = "setting:proxmox.token_secret"

// ConvertClusters does the server's part of migration 23, once, when the
// server starts (and in tests).
func (s *Server) ConvertClusters(ctx context.Context, now time.Time) error {
	if todo, err := s.st.ConvertingClusters(ctx); err != nil || !todo {
		return err
	}
	var old oldPVESetting
	if raw, err := s.st.GetSetting(ctx, "proxmox"); err == nil {
		if err := json.Unmarshal([]byte(raw), &old); err != nil {
			s.log.Warn("the old Proxmox settings can't be read", "err", err)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := s.sortNodes(ctx); err != nil {
		return err
	}
	vs, err := s.clusterViews(ctx)
	if err != nil {
		return err
	}
	used := workedWith(vs, now)
	var cs []*store.Cluster
	var said []string
	for _, v := range vs {
		c := v.C
		// What it only watched so far, it doesn't start to update by itself.
		c.Updates = len(v.Nodes) == 0 || slices.Contains(used, v)
		if c.Token() {
			if secret, err := s.box.Open(c.Secret, oldPVESecret); err != nil {
				s.log.Warn("the Proxmox token's secret can't be read: enter it again", "err", err)
			} else if c.Secret, err = s.box.Seal(secret, clusterSecret(c.ID)); err != nil {
				return err
			}
		} else if old.Method == "agent" {
			c.KeepDays, c.KeepRelupDays = cmp.Or(max(old.KeepDays, 0), 7), cmp.Or(max(old.KeepRelupDays, 0), 7)
			if slices.Contains(used, v) && (len(used) == 1 || v.ByNode[urlNode(old.URL)] != nil) {
				c.URL = old.URL
			}
		}
		cs = append(cs, c)
		said = append(said, fmt.Sprintf("%s: node updates %s", c.Title(), map[bool]string{true: "on", false: "off"}[c.Updates]))
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return err
	}
	for _, a := range agents { // of the node agent method
		if a.PVEVMID == 0 || a.PVECluster != 0 {
			continue
		}
		for _, v := range used {
			if !v.C.Alone || v.ByNode[a.PVENode] != nil {
				g := &store.PVEGuest{Cluster: v.C.ID, VMID: a.PVEVMID, Node: a.PVENode, Type: a.PVEType}
				if err := s.st.SetAgentGuest(ctx, a.ID, g, a.PVEMap, a.PVENote); err != nil {
					return err
				}
				break
			}
		}
	}
	if err := s.st.EndClusterConversion(ctx, cs); err != nil {
		return err
	}
	if len(said) > 0 {
		s.log.Info("Proxmox clusters converted", "clusters", strings.Join(said, "; "))
		_ = s.st.Audit(ctx, "system", "cluster.convert", "", strings.Join(said, "; "), "")
	}
	return nil
}

// workedWith returns what MiniRMM up to 0.22 worked with: of several
// clusters the one whose node agent was confirmed first, as long as it
// reported, and without any cluster the standalone machines.
func workedWith(vs []*clusterView, now time.Time) []*clusterView {
	var alone []*clusterView
	var main *clusterView
	rank := func(v *clusterView) (silent, first int) {
		silent, first = 1, 1<<30
		for _, n := range slices.Concat(v.Nodes, v.replaced) {
			first = min(first, n.Seq)
			if now.Sub(n.UpdatedAt) < 7*24*time.Hour {
				silent = 0
			}
		}
		return silent, first
	}
	for _, v := range vs {
		if len(v.Nodes) == 0 {
			continue
		}
		if v.C.Alone {
			alone = append(alone, v)
			continue
		}
		if main != nil {
			s1, f1 := rank(v)
			s2, f2 := rank(main)
			if cmp.Or(s1-s2, f1-f2) > 0 {
				continue
			}
		}
		main = v
	}
	if main != nil {
		return []*clusterView{main}
	}
	return alone
}

// urlNode is the node that an address of the web interface names, if it is
// one by name.
func urlNode(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	name, _, _ := strings.Cut(u.Hostname(), ".")
	return name
}
