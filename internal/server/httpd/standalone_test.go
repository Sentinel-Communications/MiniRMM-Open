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
// when it reported last.
func TestStandaloneNodeOutsideCluster(t *testing.T) {
	e := setupM8(t, threeNodes())
	lone := newFakeAgent(t, e.ts, "pve-solo", "0.15.0", api.RolePVENode, "02:00:00:00:09:01")
	if err := e.ts.st.ConfirmNodeAgent(e.ctx, lone.id); err != nil {
		t.Fatal(err)
	}
	save := func(nodes ...string) {
		t.Helper()
		f := &api.PVEFacts{CollectedAt: time.Now().Add(time.Minute), Node: "pve-solo", Version: "9.2.25",
			Quorum: api.PVEQuorum{Quorate: true, ExpectedVotes: 1, TotalVotes: 1, Quorum: 1},
			Guests: []api.PVEVM{{VMID: 900, Type: "qemu", Name: "opnsense", Node: "pve-solo", Status: "running"}}}
		for _, n := range nodes {
			f.Nodes = append(f.Nodes, api.PVENode{Name: n, Online: true})
		}
		if err := e.ts.st.SaveNodeFacts(e.ctx, lone.id, f); err != nil {
			t.Fatal(err)
		}
	}
	save("pve-solo")

	_, body := e.b.get("/cluster")
	if !strings.Contains(body, "Proxmox cluster: homelab") || !strings.Contains(body, ">pve2</a>") {
		t.Error("the cluster is missing")
	}
	for _, bad := range []string{"pve-solo", "opnsense", "mixed major versions"} {
		if strings.Contains(body, bad) {
			t.Errorf("cluster page has %q", bad)
		}
	}
	if _, body := e.b.get("/hosts/" + lone.id); !strings.Contains(body, "not part of the cluster") {
		t.Error("host page does not say it is standalone")
	}
	if _, body := e.b.get("/hosts/" + e.nodes[0].id); strings.Contains(body, "not part of") {
		t.Error("a cluster node called standalone")
	}
	if r, _ := e.b.post("/cluster/refresh", url.Values{}); !strings.Contains(flashOf(r), "on 3 nodes") {
		t.Errorf("refresh: %s", flashOf(r))
	}
	e.round(t)

	// The rolling update covers the cluster only.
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
	f := &api.PVEFacts{CollectedAt: time.Now(), Node: "pve1", Version: "8.3.2", Nodes: []api.PVENode{{Name: "pve1", Online: true}}}
	if err := e.ts.st.SaveNodeFacts(e.ctx, e.nodes[0].id, f); err != nil {
		t.Fatal(err)
	}
	if _, body := e.b.get("/hosts/" + e.nodes[0].id); strings.Contains(body, "not part of") {
		t.Error("a cluster member was set apart")
	}
}
