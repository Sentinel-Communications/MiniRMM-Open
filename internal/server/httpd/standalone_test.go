package httpd_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// A standalone Proxmox machine beside a cluster is not mixed into it, even
// when it reported last. With node updates off, it is only watched.
func TestStandaloneNodeOutsideCluster(t *testing.T) {
	e := setupM8(t, threeNodes())
	lone := newFakeAgent(t, e.ts, "pve-solo", "0.15.0", api.RolePVENode, "02:00:00:00:09:01")
	if err := e.ts.st.ConfirmNodeAgent(e.ctx, lone.id); err != nil {
		t.Fatal(err)
	}
	f := &api.PVEFacts{CollectedAt: time.Now().Add(time.Minute), Node: "pve-solo", Version: "9.2.25",
		Nodes:  []api.PVENode{{Name: "pve-solo", Online: true}},
		Quorum: api.PVEQuorum{Quorate: true, ExpectedVotes: 1, TotalVotes: 1, Quorum: 1},
		Guests: []api.PVEVM{{VMID: 900, Type: "qemu", Name: "opnsense", Node: "pve-solo", Status: "running"}}}
	if err := e.ts.srv.SaveNodeFacts(e.ctx, lone.id, f); err != nil {
		t.Fatal(err)
	}
	cluster, solo := e.clusterOf(t, e.nodes[0].id), e.clusterOf(t, lone.id)

	_, body := e.b.get(cluster)
	if !strings.Contains(body, "Proxmox cluster: homelab") || !strings.Contains(body, ">pve2</a>") {
		t.Error("the cluster is missing")
	}
	for _, bad := range []string{"pve-solo", "opnsense", "mixed major versions"} {
		if strings.Contains(body, bad) {
			t.Errorf("cluster page has %q", bad)
		}
	}
	if _, body := e.b.get(solo); !strings.Contains(body, "Proxmox machine: pve-solo") || !strings.Contains(body, "opnsense") || strings.Contains(body, ">web<") {
		t.Error("the machine's page")
	}
	if _, body := e.b.get("/hosts/" + lone.id); !strings.Contains(body, "Standalone Proxmox VE machine") {
		t.Error("host page does not say it is standalone")
	}
	for id, node := range map[string]bool{e.nodes[0].id: true, lone.id: true, e.id: false} {
		_, body := e.b.get("/hosts/" + id)
		for want, of := range map[string]bool{"not with single jobs": true, ">all mappings<": false, "Reboot now": false} {
			if strings.Contains(body, want) != (of == node) {
				t.Errorf("host page, a node: %t: %q", node, want)
			}
		}
		_, body = e.b.get("/hosts/" + id + "?tab=agent")
		if strings.Contains(body, `value="update-agent"`) == node {
			t.Errorf("the agent's tab, a node: %t", node)
		}
	}
	if _, body := e.b.get("/hosts/" + e.nodes[0].id); !strings.Contains(body, "Proxmox VE node of homelab") {
		t.Error("the host page of a cluster's node")
	}
	if r, _ := e.b.post(cluster+"/refresh", url.Values{}); !strings.Contains(flashOf(r), "on 3 nodes") {
		t.Errorf("refresh: %s", flashOf(r))
	}
	e.round(t)

	// Its node updates are off.
	if r, _ := e.b.post(solo+"/settings", url.Values{"retention_days": {"7"}, "relup_retention_days": {"7"}}); !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Fatal(flashOf(r))
	}
	if _, body := e.b.get("/hosts/" + lone.id); !strings.Contains(body, "The runs of the node policy leave it out") {
		t.Error("host page does not say that runs leave it out")
	}
	e.saveNodePolicy(t, nil)
	id := e.startRolling(t)
	r := e.drive(t, id, nil)
	if log := events(t, e, id); r.State != store.RunDone || !strings.Contains(r.Summary, "3 done") || strings.Contains(log, "pve-solo") {
		t.Errorf("%s %s\n%s", r.State, r.Summary, log)
	}
	if js, _ := e.ts.st.ListAllJobs(e.ctx, store.JobFilter{AgentID: lone.id}, 5); len(js) != 0 {
		t.Errorf("jobs on the standalone machine: %+v", js)
	}

	// A member that cannot read the cluster's state reports no cluster; it
	// is still one of its nodes.
	f = &api.PVEFacts{CollectedAt: time.Now(), Node: "pve1", Version: "8.3.2", Nodes: []api.PVENode{{Name: "pve1", Online: true}}}
	if err := e.ts.srv.SaveNodeFacts(e.ctx, e.nodes[0].id, f); err != nil {
		t.Fatal(err)
	}
	if got := e.clusterOf(t, e.nodes[0].id); got != cluster {
		t.Errorf("a cluster member was set apart: %s", got)
	}
}
