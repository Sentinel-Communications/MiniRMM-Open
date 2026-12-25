package httpd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func (s *Server) healthSettingsPage(w http.ResponseWriter, r *http.Request, code int, c healthConfig, errMsg string) {
	d := struct {
		page
		C      healthConfig
		NoRule bool
	}{page: s.basePage(r, "settings"), C: c}
	if ac, err := s.alertSettings(r.Context()); err == nil && c.Enabled {
		t, _ := alertTypeOf(alertHostHealth)
		d.NoRule = len(ac.targets(alertHostHealth, "", 0, t.Priority)) == 0
	}
	d.Flash, d.Error = r.URL.Query().Get("flash"), errMsg
	s.ui.Render(w, code, "healthsettings", "", d)
}

func (s *Server) handleHealthSettings(w http.ResponseWriter, r *http.Request) {
	c, err := s.healthSettings(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.healthSettingsPage(w, r, http.StatusOK, c, "")
}

func (s *Server) handleSaveHealthSettings(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	c := healthConfig{Enabled: r.PostFormValue("enabled") != "", Services: r.PostFormValue("services") != "", SMART: r.PostFormValue("smart") != "",
		Antivirus: r.PostFormValue("antivirus") != "", Suspended: r.PostFormValue("suspended") != "", Encryption: r.PostFormValue("encryption") != ""}
	problem := ""
	num := func(field, what string, lo, hi int) int {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(field)))
		if (err != nil || n < lo || n > hi) && problem == "" {
			problem = fmt.Sprintf("%s must be a number from %d to %d.", what, lo, hi)
		}
		return n
	}
	c.DiskPct = num("disk_pct", "The disk limit", 0, 100)
	c.MemPct = num("mem_pct", "The memory limit", 0, 100)
	c.SustainMin = num("sustain_min", "The time over the limit", 0, 240)
	load, err := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("load_per_cpu")), 64)
	if (err != nil || load < 0 || load > 100) && problem == "" {
		problem = "The load limit must be a number from 0 to 100."
	}
	c.LoadPerCPU = load
	if problem != "" {
		s.healthSettingsPage(w, r, http.StatusBadRequest, c, problem)
		return
	}
	b, _ := json.Marshal(c)
	if err := s.st.SetSetting(ctx, healthSettingKey, string(b)); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "settings.health", "", string(b), remoteIP(r))
	redirectFlash(w, r, "/settings/health", "Saved. It applies from the next check, within a minute.")
}

// handleHealthIgnore: POST /hosts/{id}/health-ignore sets the failed
// services not to alert on, one per line.
func (s *Server) handleHealthIgnore(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	names := strings.FieldsFunc(r.PostFormValue("ignore"), func(c rune) bool { return c == '\n' || c == '\r' || c == ',' })
	if err := s.st.SetHealthIgnore(ctx, id, names); err != nil {
		s.notFound(w, r)
		return
	}
	_ = s.st.Audit(ctx, sessionFrom(r).Username, "host.health-ignore", id, strings.Join(names, ","), remoteIP(r))
	redirectFlash(w, r, "/hosts/"+id+"?tab=agent", "Saved.")
}

// hostHealth is the host page's health card.
type hostHealth struct {
	H        *store.Health
	Problems []hostProblem
	Charts   []chart
	Range    string
	Limits   string
}

var healthRanges = map[string]time.Duration{"1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

func (s *Server) hostHealthFor(r *http.Request, a *store.Agent) hostHealth {
	ctx := r.Context()
	d := hostHealth{Range: r.URL.Query().Get("range")}
	if _, ok := healthRanges[d.Range]; !ok {
		d.Range = "1d"
	}
	if h, err := s.st.GetHealth(ctx, a.ID); err == nil {
		d.H = h
	}
	if c, err := s.healthSettings(ctx); err == nil {
		d.Limits = c.text()
	}
	if states, err := s.st.AlertStates(ctx); err == nil {
		d.Problems = hostProblems(states, a.ID)
	}
	span := healthRanges[d.Range]
	step := map[string]time.Duration{"1d": 15 * time.Minute, "7d": 2 * time.Hour, "30d": 4 * time.Hour}[d.Range]
	to := time.Now()
	from := to.Add(-span)
	m, err := s.st.AgentMetrics(ctx, a.ID, from, step)
	if err != nil {
		return d
	}
	pct := func(v float64) string { return strconv.FormatFloat(float64(int(v*10+0.5))/10, 'f', -1, 64) + "%" }
	if p := m["load"]; len(p) > 0 {
		d.Charts = append(d.Charts, newChart("Load", p, from, to, step, 0, func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }))
	}
	if p := m["mem"]; len(p) > 0 {
		d.Charts = append(d.Charts, newChart("Memory used", p, from, to, step, 100, pct))
	}
	if d.H != nil {
		for _, dk := range d.H.Disks {
			if p := m["disk:"+dk.Mount]; len(p) > 0 {
				d.Charts = append(d.Charts, newChart("Disk "+dk.Mount+" used", p, from, to, step, 100, pct))
			}
		}
	}
	return d
}
