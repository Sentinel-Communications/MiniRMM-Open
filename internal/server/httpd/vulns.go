package httpd

// Known vulnerabilities. Once a day, when turned on, the server downloads
// the lists Debian, Ubuntu and CISA publish (whole files; nothing about
// the hosts is sent) and compares them with the installed packages. When a
// host's packages or kernel change in between, it compares again with the
// lists it has.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/debver"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/vulns"
)

const (
	vulnKey       = "vulns"
	vulnEvery     = 24 * time.Hour
	vulnRetry     = time.Hour // after a failure
	vulnRecheck   = time.Hour // at most this often for changed hosts
	maxVulnList   = int64(300 << 20)
	vulnSeverity  = "resolute" // Ubuntu's list also rates CVEs for Debian hosts, whose list has no ratings
	debianFeed    = "debian.json.gz"
	exploitedFeed = "exploited.json"
)

type vulnSettings struct {
	Enabled   bool                  `json:"enabled"`
	TriedAt   time.Time             `json:"tried_at"`
	CheckedAt time.Time             `json:"checked_at"` // the lists were current
	FoundAt   time.Time             `json:"found_at"`   // compared with the hosts
	Hosts     string                `json:"hosts"`      // what was compared: a hash
	Result    string                `json:"result"`
	Failed    bool                  `json:"failed"`
	Files     map[string]vulnListed `json:"files,omitempty"`
}

// vulnListed lets the next download ask whether a list has changed.
type vulnListed struct {
	ETag     string `json:"etag,omitempty"`
	Modified string `json:"modified,omitempty"`
}

func (s *Server) vulnSettings(ctx context.Context) (vulnSettings, error) {
	var v vulnSettings
	raw, err := s.st.GetSetting(ctx, vulnKey)
	if errors.Is(err, store.ErrNotFound) {
		return v, nil
	} else if err != nil {
		return v, err
	}
	return v, json.Unmarshal([]byte(raw), &v)
}

func (s *Server) saveVulnSettings(ctx context.Context, v vulnSettings) error {
	b, _ := json.Marshal(v)
	return s.st.SetSetting(ctx, vulnKey, string(b))
}

func (s *Server) vulnWorker(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	force := false
	for {
		s.safely("vulnerabilities", func() {
			if err := s.VulnsOnce(ctx, time.Now(), force); err != nil && ctx.Err() == nil {
				s.log.Warn("vulnerability check failed", "err", err)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			force = false
		case <-s.vulnKick:
			force = true
		}
	}
}

// VulnsOnce downloads the lists when they are a day old (or force), and
// compares them with the hosts when either has changed.
func (s *Server) VulnsOnce(ctx context.Context, now time.Time, force bool) error {
	s.vulnMu.Lock()
	defer s.vulnMu.Unlock()
	v, err := s.vulnSettings(ctx)
	if err != nil || !v.Enabled {
		return err
	}
	hosts, sum, err := s.st.VulnHosts(ctx)
	if err != nil {
		return err
	}
	fetch := force || now.Sub(v.CheckedAt) >= vulnEvery && now.Sub(v.TriedAt) >= vulnRetry
	if !fetch && (v.CheckedAt.IsZero() || sum == v.Hosts || now.Sub(v.FoundAt) < vulnRecheck) {
		return nil
	}
	s.vulnBusy.Store(true)
	defer s.vulnBusy.Store(false)
	msg, err := s.checkVulns(ctx, &v, hosts, fetch, now)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// The switch may have been turned off meanwhile.
	cur, cerr := s.vulnSettings(ctx)
	if cerr != nil {
		return cerr
	}
	if v.Enabled = cur.Enabled; !v.Enabled {
		return errors.Join(s.st.ClearVulns(ctx), s.saveVulnSettings(ctx, v))
	}
	v.Failed = err != nil
	if fetch {
		v.TriedAt = now
	}
	if err != nil {
		v.Result = err.Error()
		return errors.Join(err, s.saveVulnSettings(ctx, v))
	}
	v.Result, v.Hosts, v.FoundAt = msg, sum, now
	if fetch {
		v.CheckedAt = now
	}
	if err := s.saveVulnSettings(ctx, v); err != nil {
		return err
	}
	s.log.Info("vulnerability check", "result", msg)
	return s.tellExploited(ctx, now)
}

const vulnTemp = ".download-"

// vulnDir is where the downloaded lists are.
func (s *Server) vulnDir() string { return filepath.Join(s.cfg.DataDir, "vulns") }

func (s *Server) vulnListURL(name string) string {
	if s.vulnURL != nil {
		return s.vulnURL(name)
	}
	switch name {
	case debianFeed:
		return "https://security-tracker.debian.org/tracker/data/json"
	case exploitedFeed:
		return "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	}
	return "https://security-metadata.canonical.com/oval/com.ubuntu." + strings.TrimSuffix(name, ".xml.bz2") + ".cve.oval.xml.bz2"
}

func (s *Server) checkVulns(ctx context.Context, v *vulnSettings, hosts []vulns.Host, fetch bool, now time.Time) (string, error) {
	if len(hosts) == 0 {
		return "no host to check yet", s.st.ClearVulns(ctx)
	}
	debian, ubuntu := map[string]bool{}, map[string]bool{vulnSeverity: true}
	for _, h := range hosts {
		if vulns.UbuntuRelease(h.Release) {
			ubuntu[h.Release] = true
		} else {
			debian[h.Release] = true
		}
	}
	names := []string{exploitedFeed}
	if len(debian) > 0 {
		names = append(names, debianFeed)
	}
	for r := range ubuntu {
		names = append(names, r+".xml.bz2")
	}
	dir := s.vulnDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if v.Files == nil {
		v.Files = map[string]vulnListed{}
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if _, err := os.Stat(p); err == nil && !fetch {
			continue
		} else if err != nil {
			delete(v.Files, n)
		}
		l, err := s.fetchVulnList(ctx, s.vulnListURL(n), p, v.Files[n])
		if err != nil {
			return "", err
		}
		v.Files[n] = l
	}
	read := func(name string, f func(io.Reader) error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fh, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		defer fh.Close()
		r, err := vulns.Open(fh)
		if err == nil {
			err = f(r)
		}
		if err != nil {
			// Don't keep a broken file: a 304 would bring it back.
			_ = os.Remove(filepath.Join(dir, name))
			delete(v.Files, name)
		}
		return err
	}
	var exploited map[string]vulns.Info
	if err := read(exploitedFeed, func(r io.Reader) (err error) { exploited, err = vulns.Exploited(r); return err }); err != nil {
		return "", err
	}
	m := vulns.NewMatcher()
	for _, h := range hosts {
		var err error
		if h.Packages, err = s.st.VulnPackages(ctx, h.ID); err != nil {
			return "", err
		}
		m.AddHost(h)
	}
	info := map[string]vulns.Info{}
	if len(debian) > 0 {
		if err := read(debianFeed, func(r io.Reader) error {
			return vulns.Debian(r, debian, func(e vulns.Entry, desc string) {
				if m.Add(e) && info[e.CVE].Summary == "" {
					info[e.CVE] = vulns.Info{Summary: vulns.Summary(desc)}
				}
			})
		}); err != nil {
			return "", err
		}
	}
	for rel := range ubuntu {
		if err := read(rel+".xml.bz2", func(r io.Reader) error {
			return vulns.Ubuntu(r, rel, func(cve string, i vulns.Info, es []vulns.Entry) {
				hit := false
				for _, e := range es {
					hit = m.Add(e) || hit
				}
				if old, ok := info[cve]; hit || ok {
					if i.Severity == "" {
						i.Severity = old.Severity
					}
					info[cve] = i
				}
			})
		}); err != nil {
			return "", err
		}
	}
	var list []*store.Vuln
	for cve, by := range m.Spreads() {
		i := info[cve]
		if x, ok := exploited[cve]; ok {
			i.Exploited, i.ExploitName, i.ExploitedFrom = true, x.ExploitName, x.ExploitedFrom
		}
		for tenant, sp := range by {
			list = append(list, &store.Vuln{CVE: cve, Tenant: tenant, Info: i, Sources: strings.Join(sp.Sources, ","),
				Hosts: sp.Hosts, Todo: sp.Todo, Fix: sp.Fix, Restart: sp.Restart, Pro: sp.Pro, None: sp.None})
		}
	}
	if err := s.st.SaveVulns(ctx, list); err != nil {
		return "", err
	}
	if err := m.Found(func(host string, found []vulns.Match) error {
		return s.st.SaveHostVulns(ctx, host, found, store.CountOf(found, func(cve string) bool { _, ok := exploited[cve]; return ok }), now)
	}); err != nil {
		return "", err
	}
	if err := s.st.DropOtherVulns(ctx, hosts); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d hosts checked", len(hosts)), nil
}

// fetchVulnList downloads a list unless it is unchanged.
func (s *Server) fetchVulnList(ctx context.Context, url, path string, old vulnListed) (vulnListed, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return old, err
	}
	req.Header.Set("User-Agent", "minirmm-server")
	req.Header.Set("Accept-Encoding", "gzip") // kept compressed on disk
	if old.ETag != "" {
		req.Header.Set("If-None-Match", old.ETag)
	}
	if old.Modified != "" {
		req.Header.Set("If-Modified-Since", old.Modified)
	}
	c := s.vulnHTTP
	if c == nil {
		c = &http.Client{CheckRedirect: httpsRedirectsOnly}
	}
	resp, err := c.Do(req)
	if err != nil {
		return old, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return old, nil
	}
	if resp.StatusCode != http.StatusOK {
		return old, fmt.Errorf("%s: %s", req.URL.Host, resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), vulnTemp)
	if err != nil {
		return old, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxVulnList+1))
	if err != nil {
		return old, fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	if n > maxVulnList {
		return old, fmt.Errorf("%s: the list is larger than %d MiB", req.URL.Host, maxVulnList>>20)
	}
	if err := errors.Join(tmp.Sync(), tmp.Close(), os.Rename(tmp.Name(), path)); err != nil {
		return old, err
	}
	return vulnListed{ETag: resp.Header.Get("ETag"), Modified: resp.Header.Get("Last-Modified")}, nil
}

// dropFixedVulns takes off a host's list what its new packages have fixed,
// without waiting for the next check. Kernels wait for it: they count once
// they run.
func (s *Server) dropFixedVulns(ctx context.Context, agentID string, soft []api.Software) error {
	have := map[string]string{}
	for _, p := range soft {
		src, ver := p.Source, p.SourceVersion
		if src == "" {
			src = p.Name
		}
		if ver == "" {
			ver = p.Version
		}
		if v, ok := have[src]; !ok || debver.Compare(ver, v) < 0 {
			have[src] = ver
		}
	}
	l, err := s.st.HostVulns(ctx, agentID, "", 100_000)
	if err != nil || len(l) == 0 {
		return err
	}
	var gone []vulns.Match
	for _, x := range l {
		if x.Source == "linux" || strings.HasPrefix(x.Source, "linux-") {
			continue
		}
		if v, ok := have[x.Source]; !ok || x.Fixed != "" && debver.Compare(v, x.Fixed) >= 0 {
			gone = append(gone, x.Match)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	return s.st.DropHostVulns(ctx, agentID, gone)
}

// tellExploited raises one alert per tenant for the exploited CVEs that are
// new there.
func (s *Server) tellExploited(ctx context.Context, now time.Time) error {
	news, err := s.st.NewExploited(ctx, now)
	for _, x := range news {
		s.tellTenant(ctx, now, x.Tenant, x.Found)
	}
	return err
}

func (s *Server) tellTenant(ctx context.Context, now time.Time, tenant int64, l []store.HostVuln) {
	var cves, lines []string
	hosts := map[string]bool{}
	for i, x := range l {
		if i == 0 || l[i-1].CVE != x.CVE { // they are in order
			cves = append(cves, x.CVE)
		}
		hosts[x.Host] = true
		if len(lines) < 40 {
			lines = append(lines, fmt.Sprintf("%s in %s on %s: %s", x.CVE, x.Source, x.Hostname, vulnStateText(x.State, x.Fixed)))
		}
	}
	if len(lines) < len(l) {
		lines = append(lines, fmt.Sprintf("and %d more", len(l)-len(lines)))
	}
	what := cves[0]
	if len(cves) > 1 {
		what = fmt.Sprintf("%d vulnerabilities", len(cves))
	}
	s.raiseNow(ctx, now, alertIn{Type: alertVuln, Key: fmt.Sprintf("%d:%d", tenant, now.UnixNano()), Tenant: tenant, Path: "/vulns?show=exploited",
		Title: fmt.Sprintf("%s known to be exploited, found on %d host%s", what, len(hosts), plural(len(hosts))),
		Body:  "CISA lists these as used in real attacks.\n\n" + strings.Join(lines, "\n")})
}

func vulnStateText(state, fixed string) string {
	switch state {
	case vulns.StateFix:
		return "fixed in " + fixed + ", update the host"
	case vulns.StateRestart:
		return "the fixed kernel is installed, restart the host"
	case vulns.StatePro:
		return "fixed in " + fixed + ", which needs Ubuntu Pro"
	}
	return "no fix yet"
}

// --- pages ---

// vulnHostRow says whether a host is covered.
type vulnHostRow struct {
	A      *store.Agent
	Counts store.VulnCounts
	Why    string // not covered
}

const maxVulnRows = 500

func (s *Server) vulnCovered(a *store.Agent, inv *store.Inventory) string {
	switch {
	case a.OSID == "windows":
		return "Windows: see its pending security updates"
	case vulns.Codename(a.OSID, a.OSVersion) == "":
		return a.OSPretty + " isn't covered"
	case inv == nil:
		return "no inventory yet"
	case !inv.Sources:
		return "update its agent to 0.19 or later"
	}
	return ""
}

func (s *Server) handleVulns(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := s.vulnSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 100 {
		q = q[:100]
	}
	show := vulnShow(r.URL.Query().Get("show"))
	d := struct {
		page
		V      vulnSettings
		Busy   bool
		Q      string
		Show   string
		Counts store.VulnCounts
		List   []*store.Vuln
		More   bool
		Hosts  []vulnHostRow
		Pager  pager
		NoRule bool
	}{page: s.basePage(r, "vulns"), V: v, Busy: s.vulnBusy.Load(), Q: q, Show: show}
	d.Flash = r.URL.Query().Get("flash")
	if v.Enabled {
		if d.Counts, err = s.st.CountVulns(ctx); err != nil {
			s.pageError(w, r, err)
			return
		}
		if d.List, err = s.st.ListVulns(ctx, store.VulnFilter{Show: strings.TrimPrefix(show, "all"), Q: q, Limit: maxVulnRows + 1}); err != nil {
			s.pageError(w, r, err)
			return
		}
		if len(d.List) > maxVulnRows {
			d.List, d.More = d.List[:maxVulnRows], true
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
		counts, err := s.st.HostVulnCounts(ctx, "")
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		for _, a := range agents {
			if a.Revoked() {
				continue
			}
			row := vulnHostRow{A: a, Why: s.vulnCovered(a, invs[a.ID])}
			if row.Why == "" {
				row.Counts = counts[a.ID]
			}
			d.Hosts = append(d.Hosts, row)
		}
		slices.SortStableFunc(d.Hosts, func(a, b vulnHostRow) int {
			if a.Counts.Exploited != b.Counts.Exploited {
				return b.Counts.Exploited - a.Counts.Exploited
			}
			return b.Counts.Todo() - a.Counts.Todo()
		})
		d.Hosts, d.Pager = pageOf(r, d.Hosts, hostsPerPage)
		if c, err := s.alertSettings(ctx); err == nil {
			t, _ := alertTypeOf(alertVuln)
			d.NoRule = len(c.targets(alertVuln, "", 0, t.Priority)) == 0
		}
	}
	s.ui.Render(w, http.StatusOK, "vulns", "", d)
}

func vulnShow(v string) string {
	switch v {
	case "exploited", "none", "all":
		return v
	}
	return "fix"
}

func (s *Server) handleVuln(w http.ResponseWriter, r *http.Request) {
	ctx, cve := r.Context(), r.PathValue("cve")
	if !vulns.ValidCVE(cve) {
		s.notFound(w, r)
		return
	}
	i, err := s.st.GetVulnInfo(ctx, cve)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	l, err := s.st.VulnOnHosts(ctx, cve)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	shown, pages := pageOf(r, l, hostsPerPage)
	s.ui.Render(w, http.StatusOK, "vuln", "", struct {
		page
		CVE   string
		I     vulns.Info
		Hosts []store.HostVuln
		Pager pager
	}{s.basePage(r, "vulns"), cve, i, shown, pages})
}

// handleVulnSettings: POST /vulns (enabled, or check=1 to check now).
func (s *Server) handleVulnSettings(w http.ResponseWriter, r *http.Request) {
	ctx, user := r.Context(), sessionFrom(r).Username
	kick := func() {
		select {
		case s.vulnKick <- struct{}{}:
		default:
		}
	}
	v, err := s.vulnSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if r.PostFormValue("check") == "1" {
		if !v.Enabled {
			redirectFlash(w, r, "/vulns", "Turn the check on first.")
			return
		}
		_ = s.st.Audit(ctx, user, "vulns.check", "", "", remoteIP(r))
		kick()
		redirectFlash(w, r, "/vulns", "Checking. It takes a minute or so; reload the page then.")
		return
	}
	v.Enabled = r.PostFormValue("enabled") == "1"
	if err := s.saveVulnSettings(ctx, v); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "vulns.settings", "", "enabled="+onOff(v.Enabled), remoteIP(r))
	if !v.Enabled {
		if err := s.st.ClearVulns(ctx); err != nil {
			s.pageError(w, r, err)
			return
		}
		redirectFlash(w, r, "/vulns", "Turned off.")
		return
	}
	kick()
	redirectFlash(w, r, "/vulns", "Turned on. The first check downloads the lists; it takes a minute or so.")
}

// hostVulnTab is the host page's Vulnerabilities tab.
type hostVulnTab struct {
	On   bool
	Why  string // not covered
	Show string
	store.VulnCounts
	List       []store.HostVuln
	More       bool
	NoKernel   bool // its kernel isn't in the lists
	CheckedAgo time.Time
}

func (s *Server) hostVulns(ctx context.Context, a *store.Agent, open bool, show string) (t hostVulnTab, err error) {
	v, err := s.vulnSettings(ctx)
	if err != nil || !v.Enabled {
		return t, err
	}
	t.On, t.CheckedAgo, t.Show = true, v.CheckedAt, vulnShow(show)
	counts, err := s.st.HostVulnCounts(ctx, a.ID)
	if t.VulnCounts = counts[a.ID]; err != nil || !open {
		return t, err
	}
	inv, err := s.st.GetInventory(ctx, a.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return t, err
	}
	if t.Why = s.vulnCovered(a, inv); t.Why != "" {
		return t, nil
	}
	t.NoKernel = !a.Container && strings.HasSuffix(a.Kernel, "-pve")
	t.List, err = s.st.HostVulns(ctx, a.ID, strings.TrimPrefix(t.Show, "all"), maxVulnRows+1)
	if len(t.List) > maxVulnRows {
		t.List, t.More = t.List[:maxVulnRows], true
	}
	return t, err
}
