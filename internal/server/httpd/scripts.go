package httpd

// Milestone 21: saved scripts. They run as root or SYSTEM, so like the
// console: each host has its own say, the server a switch for all hosts,
// and every run takes an authenticator code, is audited and alerts.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const scriptSettingKey = "scripts"

// scriptConfig is Settings → Scripts.
type scriptConfig struct {
	Enabled  bool `json:"enabled"`
	AllHosts bool `json:"all_hosts"` // also hosts whose config doesn't say
	Alert    bool `json:"alert"`
}

func (s *Server) scriptSettings(ctx context.Context) (scriptConfig, error) {
	c := scriptConfig{Alert: true}
	raw, err := s.st.GetSetting(ctx, scriptSettingKey)
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(raw), &c)
}

// scriptRefusal says why a script can't run on a host now, or "".
func (c scriptConfig) refusal(a *store.Agent, lang string) string {
	switch {
	case a.Revoked():
		return "revoked"
	case isServerHost(a):
		return "it runs the MiniRMM server"
	case a.ScriptsMode == "":
		return "agent too old: 0.16 or later needed"
	case a.ScriptsMode == api.ScriptsOff:
		return "turned off on the host"
	case a.ScriptsMode == api.ScriptsAuto && !c.AllHosts:
		return "the host leaves it to the server, which doesn't allow all hosts"
	case a.ScriptsMode == api.ScriptsAuto && overTunnel(a):
		return "it is on the tunnel, where its own config must allow scripts"
	case lang == api.LangShell && a.OSID == "windows":
		return "a shell script can't run on Windows"
	case lang == api.LangPowerShell && a.OSID != "windows":
		return "a PowerShell script runs on Windows only"
	}
	return ""
}

var scriptLangs = []option{{api.LangShell, "Shell (/bin/sh, Linux)"}, {api.LangPowerShell, "PowerShell (Windows)"}}

// --- library ---

type scriptHost struct {
	A       *store.Agent
	Refusal string
	Checked bool
}

func (s *Server) handleScripts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := s.st.ListScripts(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	runs, err := s.st.ListScriptRuns(ctx, 0, 30)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	cfg, err := s.scriptSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	p := s.basePage(r, "scripts")
	p.Flash = r.URL.Query().Get("flash")
	pick := pickedIDs(r)
	s.ui.Render(w, http.StatusOK, "scripts", "", struct {
		page
		Scripts []*store.Script
		Runs    []*store.ScriptRun
		C       scriptConfig
		Picked  int
		Query   string // the hosts picked, for links to a script
	}{p, list, runs, cfg, len(pick), pickQuery(pick)})
}

// pickedIDs are the hosts chosen on the hosts list (?id=...).
func pickedIDs(r *http.Request) []string {
	ids := r.URL.Query()["id"]
	if len(ids) > maxBulk {
		ids = ids[:maxBulk]
	}
	return ids
}

func pickQuery(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return "?" + url.Values{"id": ids}.Encode()
}

func scriptID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	return id, err == nil && id > 0
}

type scriptPage struct {
	page
	S      *store.Script
	New    bool
	Langs  []option
	C      scriptConfig
	Hosts  []scriptHost
	Runs   []*store.ScriptRun
	Picked bool
}

func (s *Server) scriptForm(w http.ResponseWriter, r *http.Request, code int, x *store.Script, errMsg string) {
	ctx := r.Context()
	d := scriptPage{page: s.basePage(r, "scripts"), S: x, New: x.ID == 0, Langs: scriptLangs}
	d.Flash, d.Error = r.URL.Query().Get("flash"), errMsg
	var err error
	if d.C, err = s.scriptSettings(ctx); err != nil {
		s.pageError(w, r, err)
		return
	}
	if x.ID != 0 {
		agents, err := s.st.ListAgents(ctx)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		pick := map[string]bool{}
		for _, id := range pickedIDs(r) {
			pick[id] = true
		}
		d.Picked = len(pick) > 0
		for _, a := range agents {
			if a.Revoked() {
				continue
			}
			h := scriptHost{A: a, Refusal: d.C.refusal(a, x.Lang)}
			h.Checked = h.Refusal == "" && pick[a.ID]
			d.Hosts = append(d.Hosts, h)
		}
		// Hosts it can run on first.
		sort.SliceStable(d.Hosts, func(i, j int) bool { return d.Hosts[i].Refusal == "" && d.Hosts[j].Refusal != "" })
		if d.Runs, err = s.st.ListScriptRuns(ctx, x.ID, 20); err != nil {
			s.pageError(w, r, err)
			return
		}
	}
	s.ui.Render(w, code, "script", "", d)
}

func (s *Server) handleScript(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("sid") == "" {
		s.scriptForm(w, r, http.StatusOK, &store.Script{Lang: api.LangShell, TimeoutSec: 300}, "")
		return
	}
	id, ok := scriptID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	x, err := s.st.GetScript(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.scriptForm(w, r, http.StatusOK, x, "")
}

func (s *Server) handleSaveScript(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	x := &store.Script{Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description")),
		Lang: r.PostFormValue("lang"), Body: strings.ReplaceAll(r.PostFormValue("body"), "\r\n", "\n")}
	if r.PathValue("sid") != "" {
		id, ok := scriptID(r)
		if !ok {
			s.notFound(w, r)
			return
		}
		x.ID = id
	}
	x.TimeoutSec, _ = strconv.Atoi(strings.TrimSpace(r.PostFormValue("timeout_min")))
	x.TimeoutSec *= 60
	problem := ""
	switch {
	case x.Name == "" || len(x.Name) > 100:
		problem = "Give the script a name of at most 100 characters."
	case len(x.Description) > 500:
		problem = "The description is longer than 500 characters."
	case x.Lang != api.LangShell && x.Lang != api.LangPowerShell:
		problem = "Choose the language."
	case strings.TrimSpace(x.Body) == "":
		problem = "The script is empty."
	case len(x.Body) > api.MaxScriptBytes:
		problem = fmt.Sprintf("The script is longer than %d KiB.", api.MaxScriptBytes>>10)
	case x.TimeoutSec < 60 || x.TimeoutSec > int(api.MaxScriptTimeout/time.Second):
		problem = fmt.Sprintf("The timeout must be 1 to %d minutes.", int(api.MaxScriptTimeout/time.Minute))
	}
	if problem != "" {
		s.scriptForm(w, r, http.StatusBadRequest, x, problem)
		return
	}
	err := s.st.SaveScript(ctx, x, si.Username, time.Now())
	switch {
	case errors.Is(err, store.ErrDuplicate):
		s.scriptForm(w, r, http.StatusBadRequest, x, "Another script has that name.")
		return
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "script.save", strconv.FormatInt(x.ID, 10), fmt.Sprintf("name=%q lang=%s bytes=%d sha256=%s", x.Name, x.Lang, len(x.Body), bodyHash(x.Body)), remoteIP(r))
	redirectFlash(w, r, fmt.Sprintf("/scripts/%d", x.ID), "Saved.")
}

func bodyHash(b string) string {
	h := sha256.Sum256([]byte(b))
	return hex.EncodeToString(h[:8])
}

func (s *Server) handleDeleteScript(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	id, ok := scriptID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	x, err := s.st.GetScript(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		redirectFlash(w, r, "/scripts", "That script is already gone.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	if err := s.st.DeleteScript(ctx, id); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "script.delete", strconv.FormatInt(id, 10), fmt.Sprintf("name=%q", x.Name), remoteIP(r))
	redirectFlash(w, r, "/scripts", "Script deleted. Its past runs keep their copy.")
}

// --- running ---

func newRunID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) handleRunScript(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	id, ok := scriptID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	x, err := s.st.GetScript(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		redirectFlash(w, r, "/scripts", "That script no longer exists.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := fmt.Sprintf("/scripts/%d", id)
	cfg, err := s.scriptSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if !cfg.Enabled {
		redirectFlash(w, r, back, "Saved scripts are turned off on the server (Settings → Scripts).")
		return
	}
	ids := r.PostForm["id"]
	if len(ids) == 0 {
		redirectFlash(w, r, back, "Choose at least one host.")
		return
	}
	if len(ids) > maxBulk {
		redirectFlash(w, r, back, fmt.Sprintf("Too many hosts (at most %d).", maxBulk))
		return
	}
	if problem, err := s.freshCode(r); err != nil {
		s.pageError(w, r, err)
		return
	} else if problem != "" {
		_ = s.st.Audit(ctx, si.Username, "script.refused", strconv.FormatInt(id, 10), "wrong code", remoteIP(r))
		redirectFlash(w, r, back+pickQuery(ids), problem)
		return
	}
	run := &store.ScriptRun{ID: newRunID(), ScriptID: x.ID, Name: x.Name, Lang: x.Lang, Body: x.Body, CreatedBy: si.Username, CreatedAt: time.Now()}
	params := map[string]string{api.ParamScriptName: x.Name, api.ParamScriptLang: x.Lang, api.ParamScriptBody: x.Body,
		api.ParamTimeoutSec: strconv.Itoa(x.TimeoutSec), api.ParamScriptRun: run.ID}
	var names []string
	skipped := map[string][]string{}
	seen := map[string]bool{}
	var queue []*store.Agent
	for _, aid := range ids {
		if seen[aid] {
			continue
		}
		seen[aid] = true
		a, err := s.st.GetAgent(ctx, aid)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			s.pageError(w, r, err)
			return
		}
		if why := cfg.refusal(a, x.Lang); why != "" {
			skipped[why] = append(skipped[why], hostLabel(a))
			continue
		}
		queue = append(queue, a)
	}
	if len(queue) == 0 {
		redirectFlash(w, r, back, "Not run: "+skipText(skipped))
		return
	}
	run.Hosts = len(queue)
	if err := s.st.AddScriptRun(ctx, run); err != nil {
		s.pageError(w, r, err)
		return
	}
	for _, a := range queue {
		if _, err := s.st.QueueJob(ctx, a.ID, api.TypeScript, params, si.Username); err != nil {
			s.pageError(w, r, err)
			return
		}
		names = append(names, hostLabel(a))
	}
	detail := fmt.Sprintf("run=%s script=%q hosts=%s sha256=%s", run.ID, x.Name, strings.Join(names, ","), bodyHash(x.Body))
	s.log.Info("script run started", "by", si.Username, "run", run.ID, "script", x.Name, "hosts", len(names))
	_ = s.st.Audit(ctx, si.Username, "script.run", strconv.FormatInt(id, 10), detail, remoteIP(r))
	if cfg.Alert {
		s.raise(ctx, alertIn{Type: alertScriptRun, Key: run.ID, Path: "/scripts/runs/" + run.ID,
			Title: fmt.Sprintf("Script %q started by %s on %d host%s", x.Name, si.Username, len(names), plural(len(names))),
			Body:  fmt.Sprintf("%s ran the saved script %q on: %s.", si.Username, x.Name, strings.Join(names, ", "))})
	}
	msg := fmt.Sprintf("Queued on %d host%s.", len(names), plural(len(names)))
	if len(skipped) > 0 {
		msg += " Skipped: " + skipText(skipped)
	}
	redirectFlash(w, r, "/scripts/runs/"+run.ID, msg)
}

func skipText(m map[string][]string) string {
	var parts []string
	for why, hosts := range m {
		parts = append(parts, strings.Join(hosts, ", ")+" ("+why+")")
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ") + "."
}

func (s *Server) handleScriptRun(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	run, err := s.st.GetScriptRun(ctx, r.PathValue("rid"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	jobs, err := s.st.ScriptRunJobs(ctx, run.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	p := s.basePage(r, "scripts")
	p.Flash = r.URL.Query().Get("flash")
	open := 0
	for _, j := range jobs {
		if j.Open() {
			open++
		}
	}
	if len(jobs) > hostsPerPage { // what went wrong comes first
		rank := func(j *store.JobRow) int {
			switch {
			case j.Status == api.JobDone:
				return 2
			case j.Open():
				return 1
			}
			return 0
		}
		slices.SortStableFunc(jobs, func(a, b *store.JobRow) int { return rank(a) - rank(b) })
	}
	shown, pages := pageOf(r, jobs, hostsPerPage)
	s.ui.Render(w, http.StatusOK, "scriptrun", "", struct {
		page
		R     *store.ScriptRun
		Jobs  []jobView
		Pager pager
		Open  int
	}{p, run, viewJobs(shown), pages, open})
}

// --- settings ---

func (s *Server) scriptSettingsPage(w http.ResponseWriter, r *http.Request, code int, c scriptConfig, errMsg string) {
	agents, err := s.st.ListAgents(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := struct {
		page
		C       scriptConfig
		Hosts   []*store.Agent
		Refused []*store.Agent
		Old     int
		NoRule  bool
	}{page: s.basePage(r, "settings"), C: c}
	on := c
	on.Enabled = true
	for _, a := range agents {
		switch {
		case a.Revoked():
		case a.ScriptsMode == "":
			d.Old++
		case a.ScriptsMode == api.ScriptsOff:
			d.Refused = append(d.Refused, a)
		case on.refusal(a, langFor(a)) == "":
			d.Hosts = append(d.Hosts, a)
		}
	}
	if ac, err := s.alertSettings(r.Context()); err == nil && c.Alert {
		t, _ := alertTypeOf(alertScriptRun)
		d.NoRule = len(ac.targets(alertScriptRun, "", 0, t.Priority)) == 0
	}
	d.Flash, d.Error = r.URL.Query().Get("flash"), errMsg
	s.ui.Render(w, code, "scriptsettings", "", d)
}

func langFor(a *store.Agent) string {
	if a.OSID == "windows" {
		return api.LangPowerShell
	}
	return api.LangShell
}

func (s *Server) handleScriptSettings(w http.ResponseWriter, r *http.Request) {
	c, err := s.scriptSettings(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.scriptSettingsPage(w, r, http.StatusOK, c, "")
}

// handleSaveScriptSettings needs an authenticator code and alerts, like the
// console's settings.
func (s *Server) handleSaveScriptSettings(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	old, err := s.scriptSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	next := scriptConfig{Enabled: r.PostFormValue("enabled") != "", AllHosts: r.PostFormValue("all_hosts") != "", Alert: r.PostFormValue("alert") != ""}
	if next == old {
		redirectFlash(w, r, "/settings/scripts", "No changes.")
		return
	}
	if problem, err := s.freshCode(r); err != nil {
		s.pageError(w, r, err)
		return
	} else if problem != "" {
		s.scriptSettingsPage(w, r, http.StatusUnauthorized, next, problem)
		return
	}
	b, _ := json.Marshal(next)
	if err := s.st.SetSetting(ctx, scriptSettingKey, string(b)); err != nil {
		s.pageError(w, r, err)
		return
	}
	detail := fmt.Sprintf("scripts=%s all_hosts=%s alert=%s", onOff(next.Enabled), onOff(next.AllHosts), onOff(next.Alert))
	s.log.Info("script settings changed", "by", si.Username, "settings", detail)
	_ = s.st.Audit(ctx, si.Username, "script.settings", "", detail, remoteIP(r))
	s.raise(ctx, alertIn{Type: alertScriptSettings, Key: fmt.Sprint(time.Now().UnixNano()), Path: "/settings/scripts",
		Title: "Script settings changed by " + si.Username, Body: "Now: " + detail + "."})
	redirectFlash(w, r, "/settings/scripts", "Saved.")
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}
