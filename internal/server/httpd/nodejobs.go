package httpd

import (
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// A Proxmox node takes node jobs (snapshots, maintenance, moving guests,
// updates) only if its own agent.yaml says so. The server can't change that,
// so its pages say which nodes refuse, and what to do there.

// jobsOffMark is in every text about a node that refuses node jobs: the
// agents' (api.NodeJobsRefused) and jobsOff's.
const jobsOffMark = "pve_host_jobs is "

// turnOnJobs is what an admin runs on such a node, as root.
const turnOnJobs = "sed -i '/^pve_host_jobs:/d' /etc/minirmm/agent.yaml && echo 'pve_host_jobs: true' >> /etc/minirmm/agent.yaml && systemctl restart minirmm-agent"

// jobsOff says that nodes refuse node jobs.
func jobsOff(nodes ...string) string {
	n := len(nodes)
	if n == 1 {
		return nodes[0] + " doesn't accept node jobs from MiniRMM: " + jobsOffMark + "off in its own /etc/minirmm/agent.yaml"
	}
	return strings.Join(nodes[:n-1], ", ") + " and " + nodes[n-1] + " don't accept node jobs from MiniRMM: " + jobsOffMark + "off in their own /etc/minirmm/agent.yaml"
}

// jobProblem is the last line of what a failed job on node said, or a plain
// reason if the node refuses node jobs.
func jobProblem(node string, j *store.JobRow) string {
	if refusedNodeJob(j) {
		return jobsOff(node)
	}
	return lastLine(j.Output)
}

func refusedNodeJob(j *store.JobRow) bool {
	return j.Status == api.JobFailed && strings.HasPrefix(j.Output, "refused: ") && strings.Contains(j.Output, api.NodeJobsRefused)
}

// nodesOff lists the nodes of agents that say they refuse node jobs.
func nodesOff(nodes []*store.NodeFacts, agents []string) []string {
	var out []string
	for _, n := range nodes {
		if n.Facts.NodeJobs == api.NodeJobsOff && contains(agents, n.AgentID) {
			out = append(out, n.Node)
		}
	}
	return out
}

// nodeJobsHelp is what the pages say about nodes that refuse node jobs.
type nodeJobsHelp struct {
	Nodes   []string // they refuse
	Fixed   bool     // none does any more
	Command string
	Then    string // what to do afterwards
}

// forRun fills h for a stopped run: which of its agents to come refuse node
// jobs, by what they said last. The node it stopped at counts as refusing
// until it says otherwise: an older agent doesn't tell.
func (h *nodeJobsHelp) forRun(nodes []*store.NodeFacts, agents []string, at string, run *store.Run) {
	h.Nodes = nodesOff(nodes, agents)
	for _, n := range nodes {
		if n.Node == at && n.Facts.NodeJobs == "" && contains(agents, n.AgentID) &&
			(strings.Contains(run.Summary, api.NodeJobsRefused) || strings.Contains(run.Summary, ": "+at)) {
			h.Nodes = append([]string{at}, h.Nodes...)
		}
	}
	h.Fixed = len(h.Nodes) == 0
}
