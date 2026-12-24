package httpd

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// reportTmpl renders the HTML part of summary and report emails. Every
// value is escaped by html/template; host names come from agents.
var reportTmpl = template.Must(template.New("r").Parse(`<!DOCTYPE html>
<html><body style="font-family:system-ui,sans-serif;font-size:14px;color:#222">
<h2 style="font-size:18px">{{.Title}}</h2>
{{range .Lines}}<p style="margin:4px 0">{{.}}</p>{{end}}
{{if .Rows}}<table style="border-collapse:collapse;margin-top:12px">
<tr>{{range .Head}}<th style="text-align:left;border-bottom:1px solid #ccc;padding:4px 10px">{{.}}</th>{{end}}</tr>
{{range .Rows}}<tr>{{range .}}<td style="border-bottom:1px solid #eee;padding:4px 10px">{{.}}</td>{{end}}</tr>{{end}}
</table>{{end}}
{{if .URL}}<p style="margin-top:16px"><a href="{{.URL}}">Open in MiniRMM</a></p>{{end}}
</body></html>`))

type reportView struct {
	Title string
	Lines []string
	Head  []string
	Rows  [][]string
	URL   string
}

func renderReport(v reportView) string {
	var b bytes.Buffer
	if err := reportTmpl.Execute(&b, v); err != nil {
		return ""
	}
	return b.String()
}

// textTable lays out rows for the plain-text part.
func textTable(head []string, rows [][]string) string {
	w := make([]int, len(head))
	for i, h := range head {
		w[i] = len(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && len(c) > w[i] && i < len(r)-1 {
				w[i] = min(len(c), 40)
			}
		}
	}
	var b strings.Builder
	line := func(r []string) {
		for i, c := range r {
			if i == len(r)-1 {
				b.WriteString(c)
			} else {
				fmt.Fprintf(&b, "%-*s  ", w[i], c)
			}
		}
		b.WriteString("\n")
	}
	line(head)
	for _, r := range rows {
		line(r)
	}
	return b.String()
}

// runEnded raises the summary for a finished run, and the threshold alert
// if it stopped on failures.
func (s *Server) runEnded(ctx context.Context, r *store.Run, state, summary string, thresholdStop bool) {
	_ = s.st.DeleteAlertState(ctx, "approval:"+r.ID)
	hosts, err := s.st.RunHosts(ctx, r.ID)
	if err != nil {
		s.log.Error("run summary", "run", r.ID, "err", err)
		return
	}
	head := []string{"Host", "Result", "Detail"}
	var rows [][]string
	var failed []string
	for _, h := range hosts {
		name := h.Hostname
		if name == "" {
			name = h.AgentID
		}
		rows = append(rows, []string{name, h.State, oneLineDetail(h.Detail)})
		if h.State == store.HostFailed {
			failed = append(failed, name+": "+oneLineDetail(h.Detail))
		}
	}
	path := "/runs/" + r.ID
	if thresholdStop {
		s.raise(ctx, alertIn{Type: alertRunStopped, Key: r.ID, GroupID: r.GroupID, Path: path, Once: true,
			Title: fmt.Sprintf("Patch run for %s stopped after %d failures", r.GroupName, len(failed)),
			Body:  fmt.Sprintf("The patch run for group %s stopped at its failure threshold (%d). Hosts not yet started were skipped.\n\n%s", r.GroupName, r.Policy.FailureThreshold, strings.Join(failed, "\n"))})
	}
	title := fmt.Sprintf("Patch run for %s: %s", r.GroupName, state)
	lines := []string{
		"Group: " + r.GroupName + " (" + r.Trigger + ")",
		"Started: " + r.StartedAt.Format(time.RFC1123) + ", ended: " + time.Now().Format(time.RFC1123),
		"Result: " + summary,
	}
	c, _ := s.alertSettings(ctx)
	url := ""
	if c != nil {
		url = strings.TrimRight(s.dashboardURL(c), "/") + path
	}
	s.raise(ctx, alertIn{Type: alertRunSummary, Key: r.ID, GroupID: r.GroupID, Path: path, Once: true, Title: title,
		Body: strings.Join(lines, "\n") + "\n\n" + textTable(head, rows),
		HTML: renderReport(reportView{Title: title, Lines: lines, Head: head, Rows: rows, URL: url})})
}

// approvalsWaiting raises "waiting for approval" when more hosts of a run
// wait than last time.
func (s *Server) approvalsWaiting(ctx context.Context, r *store.Run, hosts []*store.RunHost) {
	var names []string
	for _, h := range hosts {
		if h.State == store.HostWaitingApproval || h.State == store.HostNeedsReapproval {
			n := h.Hostname
			if n == "" {
				n = h.AgentID
			}
			names = append(names, n+" ("+h.State+")")
		}
	}
	if len(names) == 0 {
		return
	}
	key := "approval:" + r.ID
	states, err := s.st.AlertStates(ctx)
	if err != nil {
		return
	}
	if prev, _ := strconv.Atoi(states[key].Value); len(names) <= prev {
		return
	}
	if err := s.st.SetAlertState(ctx, key, strconv.Itoa(len(names)), time.Now()); err != nil {
		return
	}
	sort.Strings(names)
	s.raise(ctx, alertIn{Type: alertApproval, Key: r.ID, GroupID: r.GroupID, Path: "/approvals",
		Title: fmt.Sprintf("%d host%s in the %s patch run waiting for approval", len(names), plural(len(names)), r.GroupName),
		Body: fmt.Sprintf("These hosts in group %s will not be patched until their updates are approved (needs-reapproval: the approved set is no longer what the mirror offers). The window ends %s.\n\n%s",
			r.GroupName, r.WindowEnd.Format(time.RFC1123), strings.Join(names, "\n"))})
}

func oneLineDetail(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

// weeklyReport builds the weekly report.
func (s *Server) weeklyReport(ctx context.Context, now time.Time, agents []*store.Agent, scans map[string]*store.Scan) (alertIn, error) {
	var total, online, offline, pendingHosts, pending, security, reboot int
	head := []string{"Host", "Status", "Pending", "Security", "Reboot"}
	var rows [][]string
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		total++
		status := "online"
		if a.LastSeen.IsZero() || now.Sub(a.LastSeen) > s.cfg.OfflineAfter() {
			status = "offline"
			offline++
		} else {
			online++
		}
		p, sec, rb := "–", "–", ""
		if sc := scans[a.ID]; sc != nil {
			p, sec = strconv.Itoa(sc.Pending), strconv.Itoa(sc.Security)
			pending += sc.Pending
			security += sc.Security
			if sc.Pending > 0 {
				pendingHosts++
			}
			if sc.RebootRequired {
				reboot++
				rb = "yes"
			}
		}
		if status == "offline" || p != "0" || rb != "" {
			rows = append(rows, []string{hostLabel(a), status, p, sec, rb})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	runs, err := s.st.ListRuns(ctx, "", 500)
	if err != nil {
		return alertIn{}, err
	}
	runStates := map[string]int{}
	weekAgo := now.Add(-7 * 24 * time.Hour)
	for _, r := range runs {
		if r.StartedAt.After(weekAgo) {
			runStates[r.State]++
		}
	}
	alerts, err := s.st.ListAlerts(ctx, store.AlertFilter{}, 2000)
	if err != nil {
		return alertIn{}, err
	}
	nAlerts := 0
	for _, al := range alerts {
		if al.CreatedAt.After(weekAgo) && al.Type != alertWeekly && al.Type != alertTest {
			nAlerts++
		}
	}
	title := "MiniRMM weekly report"
	lines := []string{
		fmt.Sprintf("Hosts: %d (%d online, %d offline)", total, online, offline),
		fmt.Sprintf("Pending updates: %d on %d hosts, %d security", pending, pendingHosts, security),
		fmt.Sprintf("Hosts needing a reboot: %d", reboot),
		fmt.Sprintf("Patch runs this week: %d done, %d stopped, %d running", runStates[store.RunDone], runStates[store.RunStopped], runStates[store.RunRunning]),
		fmt.Sprintf("Alerts this week: %d", nAlerts),
	}
	if n, hosts, err := s.outdatedContainers(ctx); err != nil {
		return alertIn{}, err
	} else if n >= 0 {
		lines = append(lines, fmt.Sprintf("Containers with a newer image: %d on %d hosts", n, hosts))
	}
	if len(rows) == 0 {
		lines = append(lines, "Every host is online and up to date.")
	}
	c, _ := s.alertSettings(ctx)
	url := ""
	if c != nil {
		url = strings.TrimRight(s.dashboardURL(c), "/") + "/hosts"
	}
	body := strings.Join(lines, "\n")
	if len(rows) > 0 {
		body += "\n\nHosts that need attention:\n" + textTable(head, rows)
	}
	return alertIn{Type: alertWeekly, Path: "/hosts", Title: title, Body: body,
		HTML: renderReport(reportView{Title: title, Lines: lines, Head: head, Rows: rows, URL: url})}, nil
}
