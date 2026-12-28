package httpd

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// TestConvertClusters: what a server up to 0.22 worked with goes on as it
// was, and what it only watched isn't updated by itself. The database is as
// migration 23 leaves it.
func TestConvertClusters(t *testing.T) {
	const (
		agents = `{"method":"agent","url":"https://two.lan:8006","retention_days":2,"relup_retention_days":30}`
		token  = `{"url":"https://pve1.lan:8006","token_id":"m@pve!r","secret_sealed":"x","retention_days":2}`
	)
	lab := []string{"r router - Y router", "a pve1 lab X pve1,pve2", "o pve9 other Z pve9", "b pve2 lab X pve1,pve2"}
	machines := []string{"a one - X one", "b two - Y two"}
	for _, tc := range []struct {
		name    string
		setting string
		nodes   []string
		host    string // the guest it had: "vmid node"
		synced  bool   // the token's cluster had been read
		// "number name: updates, days, days, URL" of each in the order they
		// were confirmed, but the token's first, and the host's guest
		want string
	}{
		{"node agents, a cluster and what was only watched", agents, lab, "100 pve1", false,
			"1 router: false 2 30 , 2 lab: true 2 30 https://two.lan:8006, 3 other: false 2 30 ; 2:100 pve1"},
		{"node agents, machines", agents, machines, "100 two", false,
			"1 one: true 2 30 , 2 two: true 2 30 https://two.lan:8006; 2:100 two"},
		{"an API token", token, lab, "100 pve1", true,
			"1 lab: true 2 7 https://pve1.lan:8006, 2 router: false 7 7 , 3 other: false 7 7 ; 1:100 pve1"},
		{"an API token and no agents on the nodes", token, nil, "100 pve1", true, "1 : true 2 7 https://pve1.lan:8006; 1:100 pve1"},
		{"node agents without any setting", "", lab, "", false, "1 router: false 7 7 , 2 lab: true 7 7 , 3 other: false 7 7 ; none"},
		{"nothing", "", nil, "", false, "; none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newBareLab(t)
			host := l.host("h", "", "02:00:00:00:00:00")
			guest := &store.PVEGuest{Type: "qemu", MACs: []string{"02:00:00:00:00:00"}}
			fmt.Sscan(tc.host, &guest.VMID, &guest.Node)
			if tc.setting == token {
				sealed, err := l.s.box.Seal("the secret", oldPVESecret)
				if err != nil {
					t.Fatal(err)
				}
				if err := l.s.st.AddCluster(l.ctx, &store.Cluster{Method: store.MethodToken, URL: "https://pve1.lan:8006", TokenID: "m@pve!r", Secret: sealed, Updates: true, KeepDays: 2}); err != nil {
					t.Fatal(err)
				}
				guest.Cluster = 1
			}
			if tc.synced {
				if err := l.s.st.ReplaceGuests(l.ctx, 1, []store.PVEGuest{*guest}, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setting != "" {
				if err := l.s.st.SetSetting(l.ctx, "proxmox", tc.setting); err != nil {
					t.Fatal(err)
				}
			}
			if guest.VMID != 0 {
				if err := l.s.st.SetAgentGuest(l.ctx, host, guest, store.MapManual, "note"); err != nil {
					t.Fatal(err)
				}
			}
			for _, line := range tc.nodes {
				n := nodeReports(t, line+" 0")[0]
				n.Facts.Guests[0].MACs = map[bool][]string{true: guest.MACs}[n.Cluster == "lab"]
				if _, err := l.s.st.SaveNodeFacts(l.ctx, l.host(n.AgentID, api.RolePVENode), n.Facts); err != nil { // not sorted
					t.Fatal(err)
				}
			}
			state := func() string {
				var out []string
				for _, v := range l.views() {
					out = append(out, fmt.Sprintf("%d %s: %t %d %d %s", v.C.ID, v.C.Name, v.C.Updates, v.C.KeepDays, v.C.KeepRelupDays, v.C.URL))
				}
				a, err := l.s.st.GetAgent(l.ctx, host)
				if err != nil {
					t.Fatal(err)
				}
				is := "none"
				if a.Guest() && a.PVEMap == store.MapManual && a.PVENote == "note" {
					is = fmt.Sprintf("%d:%d %s", a.PVECluster, a.PVEVMID, a.PVENode)
				}
				return strings.Join(out, ", ") + "; " + is
			}
			if err := l.s.ConvertClusters(l.ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			if got := state(); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
			for _, v := range l.views() {
				if !v.C.Token() {
					continue
				}
				if s, err := l.s.box.Open(v.C.Secret, clusterSecret(v.C.ID)); err != nil || s != "the secret" {
					t.Errorf("the token's secret: %q, %v", s, err)
				}
			}
			// It does that once.
			for _, v := range l.views() {
				v.C.Updates = !v.C.Updates
				if err := l.s.st.SaveCluster(l.ctx, v.C); err != nil {
					t.Fatal(err)
				}
			}
			was := state()
			if err := l.s.ConvertClusters(l.ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			if got := state(); got != was {
				t.Errorf("again: %s\nwas    %s", got, was)
			}
		})
	}
}
