package httpd_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// TestOldNodeRefusal: agents before 0.24.1 only say that node jobs are off
// when they refuse one, and runs stopped by them have their words.
func TestOldNodeRefusal(t *testing.T) {
	e := setupM8(t, threeNodes())
	e.saveNodePolicy(t, nil)
	for _, n := range e.nodes {
		n.hostJob = false
		e.start(t, n)
	}
	id := e.startRolling(t)
	e.drive(t, id, nil)
	nodes, _ := e.ts.st.ListNodeFacts(e.ctx)
	for _, n := range nodes {
		n.Facts.NodeJobs = ""
		if _, err := e.ts.st.SaveNodeFacts(e.ctx, n.AgentID, n.Facts); err != nil {
			t.Fatal(err)
		}
	}
	old := "stopped at pve1, step Precheck: precheck job failed: refused: host-only job, and " + api.NodeJobsRefused + " /etc/minirmm/agent.yaml"
	for _, sum := range []string{old, "stopped at pve1, step Precheck: pve1 doesn't accept node jobs from MiniRMM: pve_host_jobs is off in its own /etc/minirmm/agent.yaml"} {
		if _, err := e.ts.st.DB().Exec(`UPDATE runs SET summary = ? WHERE id = ?`, sum, id); err != nil {
			t.Fatal(err)
		}
		if _, body := e.b.get("/runs/" + id); !strings.Contains(body, "Node jobs are off on pve1<") {
			t.Errorf("no help for %q", sum)
		}
	}
	if _, err := e.ts.st.DB().Exec(`UPDATE runs SET summary = ? WHERE id = ?`, "stopped at pve1, step Reboot: something else", id); err != nil {
		t.Fatal(err)
	}
	if _, body := e.b.get("/runs/" + id); strings.Contains(body, "Node jobs are") || !strings.Contains(body, "something else") {
		t.Error("node jobs blamed for something else")
	}
	if _, body := e.b.get("/cluster/1"); !strings.Contains(body, "too old to say whether it accepts node jobs") || strings.Contains(body, "Node jobs are off") {
		t.Error("cluster page")
	}
}

// TestRunNowFromList: every group with hosts can be patched by hand from
// the list of policies.
func TestRunNowFromList(t *testing.T) {
	e := setupM8(t, threeNodes())
	empty, err := e.ts.st.CreateGroup(e.ctx, "Nobody")
	if err != nil {
		t.Fatal(err)
	}
	_, body := e.b.get("/policies")
	forms := regexp.MustCompile(`action="(/policies/\d+/run)"`).FindAllStringSubmatch(body, -1)
	if len(forms) != 2 || !strings.Contains(body, "Start a patch run for Default now (1 host, ") || strings.Contains(body, "for Nobody now") {
		t.Fatalf("group %d is empty; forms: %v", empty, forms)
	}
	for _, f := range forms {
		r, _ := e.b.post(f[1], url.Values{})
		if loc := r.Request.URL.Path; !strings.HasPrefix(loc, "/runs/") {
			t.Errorf("%s: %s", f[1], loc)
		}
	}
	if _, body = e.b.get("/policies"); !strings.Contains(body, ">running</a>") {
		t.Error("the list doesn't show the run")
	}
}
