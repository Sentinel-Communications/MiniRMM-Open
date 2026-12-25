package httpd_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode/pvesim"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/registry"
	"github.com/sentinel-communications/minirmm-open/internal/server/releases"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Regression tests for the findings of code audit 6.

// TestPatchLeftRunning (S4): an installation that outlives its job goes on.
// The job says so, the packages are scanned again only when it has ended,
// and no reboot cuts it off.
func TestPatchLeftRunning(t *testing.T) {
	oldWait, oldPoll := patcher.LockWait, agent.InstallerPoll
	t.Cleanup(func() { patcher.LockWait, agent.InstallerPoll = oldWait, oldPoll })
	patcher.LockWait, agent.InstallerPoll = 50*time.Millisecond, 10*time.Millisecond
	e := setupM4(t)
	ctx := context.Background()
	var busy atomic.Value
	busy.Store("")
	asked, ends := 0, 0 // ends: it is over at this question
	e.extra = []agent.Option{agent.WithInstalling(func() string {
		if asked++; asked == ends {
			busy.Store("")
		}
		return busy.Load().(string)
	})}
	e.ag = e.newAgent(t)
	round := func() {
		t.Helper()
		if err := e.ag.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	scanned := func() time.Time {
		t.Helper()
		s, err := e.ts.st.GetScan(ctx, e.id)
		if err != nil {
			t.Fatal(err)
		}
		return s.ScannedAt
	}
	round()
	first := scanned()

	e.fake.failWith = &command.LeftRunning{Name: "apt-get", PID: 4321, Why: "the time limit was reached"}
	busy.Store("apt-get (process 4321) is installing packages")
	e.action(t, "patch-all")
	round()
	j := e.lastJob(t, "patch")
	if j.Status != api.JobFailed || !strings.Contains(j.Output, "apt-get (process 4321) was left running") || !strings.Contains(j.Output, "scanned again when it has ended") {
		t.Fatalf("%s\n%s", j.Status, j.Output)
	}
	round()
	if !scanned().Equal(first) {
		t.Error("scanned while the installation was still running")
	}

	// No reboot while it runs, whichever way it was asked for.
	e.fake.reboot = true
	for _, how := range []string{"reboot-if-required", "reboot-now"} {
		e.action(t, how)
		round()
		if j = e.lastJob(t, "reboot"); j.Status != api.JobFailed || !strings.Contains(j.Output, "refused, not rebooting: apt-get (process 4321)") || len(e.boots) != 0 {
			t.Fatalf("%s: %s %v\n%s", how, j.Status, e.boots, j.Output)
		}
	}

	// It ends: the next round scans, once.
	busy.Store("")
	time.Sleep(1100 * time.Millisecond) // the server keeps whole seconds
	round()
	again := scanned()
	if !again.After(first) {
		t.Error("not scanned after the installation ended")
	}
	time.Sleep(1100 * time.Millisecond)
	round()
	if !scanned().Equal(again) {
		t.Error("scans every round")
	}

	// A reboot waits for an installation that ends in time.
	busy.Store("dpkg (process 9) is installing packages")
	asked, ends = 0, 3
	patcher.LockWait = time.Minute
	e.action(t, "reboot-now")
	round()
	if j = e.lastJob(t, "reboot"); j.Status != store.JobRunning || !strings.Contains(j.Output, "waiting: dpkg (process 9)") || len(e.boots) != 1 || asked < 2 {
		t.Fatalf("%s %v %d\n%s", j.Status, e.boots, asked, j.Output)
	}
}

// burst sends n forms at the same moment, while something else holds the
// database, and counts the answers that contain each text.
func burst(t *testing.T, b *browser, path string, n int, form func(i int) url.Values, texts ...string) map[string]int {
	t.Helper()
	clients := make([]*http.Client, 4)
	for i := range clients {
		clients[i] = &http.Client{Jar: b.hc.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: x509Pool(b.ts), ServerName: "127.0.0.1"}}}
	}
	var mu sync.Mutex
	out := map[string]int{}
	var wg, ready sync.WaitGroup
	start := make(chan struct{})
	ready.Add(n)
	for i := range n {
		wg.Go(func() {
			// Everything but the last byte first, then all are completed.
			f := form(i).Encode()
			pr, pw := io.Pipe()
			req, _ := http.NewRequest(http.MethodPost, b.base+path, pr)
			req.ContentLength = int64(len(f))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", b.base)
			go func() {
				_, _ = io.WriteString(pw, f[:len(f)-1])
				ready.Done()
				<-start
				_, _ = io.WriteString(pw, f[len(f)-1:])
				pw.Close()
			}()
			resp, err := clients[i%len(clients)].Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			loc, _ := url.QueryUnescape(resp.Header.Get("Location"))
			mu.Lock()
			defer mu.Unlock()
			for _, s := range texts {
				if strings.Contains(string(body)+loc, s) {
					out[s]++
				}
			}
		})
	}
	ready.Wait()
	time.Sleep(200 * time.Millisecond)
	tx, err := b.ts.st.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	close(start)
	time.Sleep(300 * time.Millisecond)
	_ = tx.Rollback()
	wg.Wait()
	return out
}

// TestCodesAtOnce (S1): wrong codes sent at the same moment don't get past
// the limit together: not at the login, not inside a session.
func TestCodesAtOnce(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	const n = 120
	const wrong, tooMany = "Wrong or already used", "Too many wrong codes"
	code := func(b *browser) func(int) url.Values {
		return func(i int) url.Values { return url.Values{"csrf": {b.csrf}, "code": {fmt.Sprintf("%06d", i)}} }
	}
	ts.srv.ResetLimits()
	b2 := newBrowser(t, ts)
	b2.post("/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	b2.get("/login/totp")
	if got := burst(t, b2, "/login/totp", n, code(b2), wrong, tooMany); got[wrong] != 5 || got[tooMany] != n-5 {
		t.Errorf("login: %v", got)
	}
	ts.srv.ResetLimits()
	b.get("/hosts")
	if got := burst(t, b, "/settings/scripts", n, code(b), wrong, tooMany); got[wrong] != 5 || got[tooMany] != n-5 {
		t.Errorf("in a session: %v", got)
	}
}

// TestAgentLimits (S5): what one hacked agent can make the server store or
// send is bounded; the others don't notice.
func TestAgentLimits(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	enroll := func() *client.Client {
		c := newAgent(t, ts, ts.ca.RootFingerprint())
		if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
			t.Fatal(err)
		}
		return c
	}
	bad, good := enroll(), enroll()
	ts.srv.SetAgentLimits(httpd.CheckinsPerMin, httpd.ReportsPerMin)
	count := func(q string) (n int) {
		t.Helper()
		if err := ts.st.DB().QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// New full disks with every check-in.
	ok, refused := 0, 0
	for i := range 40 {
		f := testFacts("test")
		for d := range 32 {
			f.Disks = append(f.Disks, api.DiskUse{Mount: fmt.Sprintf("/m%d-%d", i, d), FS: "ext4", TotalKB: 100000000, AvailKB: 1})
		}
		_, err := bad.Checkin(ctx, f)
		switch {
		case err == nil:
			ok++
		case client.IsStatus(err, http.StatusTooManyRequests):
			refused++
		default:
			t.Fatal(err)
		}
		ts.srv.AlertsOnce(ctx, time.Now())
	}
	if ok != 30 || refused != 10 {
		t.Errorf("%d check-ins accepted, %d refused", ok, refused)
	}
	if err := ts.st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(DISTINCT metric) FROM agent_metrics`); n < 90 || n > 100 {
		t.Errorf("history holds %d different names", n)
	}
	if n := count(`SELECT count(*) FROM alerts WHERE type = 'host-health'`); n != 21 {
		t.Errorf("%d alerts", n)
	}
	// A disk it had before still gets its history.
	if n := count(`SELECT count(*) FROM agent_metrics WHERE step = 900 AND metric = 'disk:/m0-0'`); n != 1 {
		t.Errorf("history of the first disk: %d", n)
	}

	// Certificate renewals.
	ok, refused = 0, 0
	for range 12 {
		if err := bad.Renew(ctx); err == nil {
			ok++
		} else if client.IsStatus(err, http.StatusTooManyRequests) {
			refused++
		} else {
			t.Fatal(err)
		}
	}
	if ok != 5 || refused != 7 || count(`SELECT count(*) FROM audit WHERE action = 'agent.cert-renew'`) != 5 {
		t.Errorf("%d renewals accepted, %d refused", ok, refused)
	}
	if _, err := good.Checkin(ctx, testFacts("test")); err != nil {
		t.Errorf("another agent: %v", err)
	}
	if err := good.Renew(ctx); err != nil {
		t.Errorf("another agent's renewal: %v", err)
	}
}

// TestStrangersInAudit (S5): wrong enrollment tokens and logins don't bury
// the audit log.
func TestStrangersInAudit(t *testing.T) {
	ts := startServer(t)
	for range 100 {
		ts.srv.AuditStranger("agent.enroll-refused")
	}
	l, err := ts.st.ListAudit(context.Background(), "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	n, note := 0, 0
	for _, e := range l {
		if e.Action == "agent.enroll-refused" {
			n++
			if strings.Contains(e.Detail, "only in the server's log") {
				note++
			}
		}
	}
	if n != 61 || note != 1 {
		t.Errorf("%d entries, %d say that there were more", n, note)
	}
}

// TestLoginGuessing: wrong passwords for one user from many addresses are
// limited, without locking out an address the user logged in from.
func TestLoginGuessing(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	try := func(ip, pw string) string {
		return ts.srv.Login(ip, "admin", pw)
	}
	for i := range 30 {
		if s := try(fmt.Sprintf("192.0.2.%d:1", i+1), "wrong password"); !strings.Contains(s, "Wrong username or password") {
			t.Fatalf("%d: %s", i, s)
		}
	}
	if s := try("192.0.2.99:1", "correct horse battery"); !strings.Contains(s, "Too many failed logins for this user") {
		t.Errorf("a new address: %s", s)
	}
	_ = ts.st.Audit(ctx, "admin", "login", "", "method=totp", "192.0.2.50")
	if s := try("192.0.2.50:1", "correct horse battery"); s != "ok" {
		t.Errorf("the admin's own address: %s", s)
	}
	// An IPv6 network counts as one address.
	ts.srv.ResetLimits()
	for i := range 5 {
		if s := try(fmt.Sprintf("[2001:db8::%x]:1", i+1), "wrong password"); !strings.Contains(s, "Wrong username or password") {
			t.Fatalf("%d: %s", i, s)
		}
	}
	if s := try("[2001:db8::ffff]:1", "correct horse battery"); !strings.Contains(s, "Too many login attempts") {
		t.Errorf("the same network: %s", s)
	}
	if s := try("[2001:db8:0:1::1]:1", "correct horse battery"); s != "ok" {
		t.Errorf("another network: %s", s)
	}
	// Names that differ only in upper and lower case are one user.
	if err := ts.st.CreateUser(ctx, "Admin", hash); err != store.ErrUserExists {
		t.Errorf("Admin next to admin: %v", err)
	}
}

// TestRefusedResult (S2): a job result the server refuses doesn't keep the
// agent from checking in, and the job still gets its end.
func TestRefusedResult(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "x", 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	cfg := agentCfgs[c]
	on := true
	cfg.Scripts.Enabled = &on
	ag, err := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "test",
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return &aptSim{}, nil }))
	if err != nil {
		t.Fatal(err)
	}
	round := func() {
		t.Helper()
		if err := ag.RunOnce(ctx); err != nil {
			t.Fatalf("no check-in: %v", err)
		}
	}
	round()
	script := func(body string) string {
		t.Helper()
		jid, err := ts.st.QueueJob(ctx, id, api.TypeScript, map[string]string{api.ParamScriptLang: "sh", api.ParamTimeoutSec: "20", api.ParamScriptBody: body}, "test")
		if err != nil {
			t.Fatal(err)
		}
		return jid
	}
	job := func(jid string) *store.JobRow {
		t.Helper()
		j, err := ts.st.GetJob(ctx, jid)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	unsent := func() int {
		t.Helper()
		j, err := journal.Peek(cfg.StateDir + "/jobs")
		if err != nil {
			t.Fatal(err)
		}
		l, err := j.Unacked()
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	// Output that JSON makes six times as long still fits.
	for _, body := range []string{"head -c 300000 /dev/urandom", "yes '<a&b>' | head -c 300000", "head -c 300000 /dev/zero"} {
		jid := script(body)
		round()
		if j := job(jid); j.Status != api.JobDone || len(j.Output) < 200_000 {
			t.Errorf("%s: %s, %d bytes of output", body, j.Status, len(j.Output))
		}
	}
	filter := func(refuse func(path string, body []byte) bool) {
		f := func(w http.ResponseWriter, r *http.Request) bool {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(b))
			if !refuse(r.URL.Path, b) {
				return false
			}
			http.Error(w, "<h1>Blocked</h1>", http.StatusForbidden)
			return true
		}
		ts.onAgent.Store(&f)
	}

	// A filter on the way that dislikes the output.
	filter(func(_ string, b []byte) bool { return bytes.Contains(b, []byte("evil")) })
	jid := script("printf 'ev%s\\n' il")
	round()
	if j := job(jid); !j.Open() {
		t.Fatalf("the filter let the result pass: %s\n%s", j.Status, j.Output)
	}
	round()
	if j := job(jid); j.Status != api.JobDone || !strings.Contains(j.Output, "refused this job's result with its output (") {
		t.Errorf("%s: %s", j.Status, j.Output)
	}

	// Everything refused, check-ins too: nothing is given up yet.
	jid = script("echo hi")
	filter(func(p string, _ []byte) bool { return strings.HasSuffix(p, "/result") })
	round()
	filter(func(string, []byte) bool { return true })
	for range 3 {
		if err := ag.RunOnce(ctx); err == nil {
			t.Fatal("checked in through a filter that refuses everything")
		}
	}
	if n := unsent(); n != 1 {
		t.Errorf("%d results kept, not 1", n)
	}
	// Check-ins pass, but no result ever does: given up.
	filter(func(p string, _ []byte) bool { return strings.HasSuffix(p, "/result") })
	round()
	if n := unsent(); n != 0 {
		t.Errorf("%d results still being sent", n)
	}
	if j := job(jid); !j.Open() {
		t.Errorf("job: %s", j.Status)
	}
	// And the next job runs.
	ts.onAgent.Store(nil)
	jid = script("echo hi")
	round()
	if j := job(jid); j.Status != api.JobDone {
		t.Errorf("the next job: %s", j.Status)
	}
}

// TestDeadChannel (P1): a channel that doesn't answer holds up neither the
// other channels nor its own queue for long.
func TestDeadChannel(t *testing.T) {
	defer httpd.SetSendTiming(400*time.Millisecond, 30*time.Second)()
	e := setupM6(t)
	ctx := context.Background()
	hang := make(chan struct{})
	tries := atomic.Int32{}
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		tries.Add(1)
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer dead.Close()
	defer close(hang)
	e.saveChannel(t, "/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"dead"}, "enabled": {"on"}, "webhook_format": {"json"}, "webhook_url": {dead.URL}})
	id := channelID(t, e, "dead")
	if r, _ := e.b.postCode("/settings/alerts/rules", url.Values{"enabled": {"on"}, "type": {"patch-failed"}, "channel": {id}}); flashOf(r) != "Rule saved." {
		t.Fatal(flashOf(r))
	}
	for i := range 5 {
		e.ts.srv.RaiseAlert("patch-failed", fmt.Sprint(i), "", 0, fmt.Sprintf("Problem %d", i), "x")
	}
	start := time.Now()
	e.ts.srv.AlertsOnce(ctx, start.Add(time.Second))
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("the pass took %s", d)
	}
	if n := tries.Load(); n != 1 {
		t.Errorf("the dead channel was tried %d times in one pass", n)
	}
	if n, m := len(ntfyWith(e.ntfy, "Problem")), len(mailsWith(e.smtp, "Problem")); n != 5 || m != 5 {
		t.Errorf("%d of 5 on ntfy, %d of 5 by mail", n, m)
	}
	l, _ := e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "patch-failed"}, 10)
	for _, a := range l {
		if a.State != store.AlertPending || a.Attempts != 1 || a.Deliveries["ntfy"] != store.DeliverySent || a.Deliveries["email"] != store.DeliverySent || a.Deliveries[id] != store.DeliveryPending {
			t.Errorf("%s: %s, attempts %d, %v", a.Title, a.State, a.Attempts, a.Deliveries)
		}
	}
	// It is tried 5 times in all, then the alerts say so; nothing is sent twice.
	for i := range 6 {
		e.ts.srv.AlertsOnce(ctx, start.Add(time.Duration(i+1)*20*time.Minute))
	}
	if n := tries.Load(); n != 5 {
		t.Errorf("tried %d times in all", n)
	}
	l, _ = e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "patch-failed"}, 10)
	for _, a := range l {
		if a.State != store.AlertFailed || a.Deliveries[id] != store.DeliveryFailed {
			t.Errorf("in the end: %s: %s, %v", a.Title, a.State, a.Deliveries)
		}
	}
	if n, m := len(ntfyWith(e.ntfy, "Problem")), len(mailsWith(e.smtp, "Problem")); n != 5 || m != 5 {
		t.Errorf("in the end %d on ntfy, %d by mail", n, m)
	}
}

// TestSlowChannel: a channel that takes long for each message goes on in
// the next pass; that costs no attempt.
func TestSlowChannel(t *testing.T) {
	defer httpd.SetSendTiming(5*time.Second, 300*time.Millisecond)()
	e := setupM6(t)
	ctx := context.Background()
	n := atomic.Int32{}
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		time.Sleep(100 * time.Millisecond)
	}))
	defer slow.Close()
	e.saveChannel(t, "/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"slow"}, "enabled": {"on"}, "webhook_format": {"json"}, "webhook_url": {slow.URL}})
	if r, _ := e.b.postCode("/settings/alerts/rules", url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {channelID(t, e, "slow")}}); flashOf(r) != "Rule saved." {
		t.Fatal(flashOf(r))
	}
	const all = 8
	for i := range all {
		e.ts.srv.RaiseAlert("vuln-exploited", fmt.Sprint(i), "", 0, "Report", "x")
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(time.Second))
	if k := n.Load(); k == 0 || k == all {
		t.Errorf("%d of %d sent in the first pass", k, all)
	}
	for range all {
		e.ts.srv.AlertsOnce(ctx, time.Now().Add(time.Second))
	}
	if k := n.Load(); k != all {
		t.Errorf("%d of %d sent in the end", k, all)
	}
	l, _ := e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "vuln-exploited"}, 10)
	for _, a := range l {
		if a.State != store.AlertSent || a.Attempts > 2 {
			t.Errorf("%s after %d attempts: %s", a.State, a.Attempts, a.LastError)
		}
	}
}

// TestAlertStorm: hundreds of hosts go offline at once. People get one
// message, programs all of them.
func TestAlertStorm(t *testing.T) {
	e := setupM6(t)
	ctx := context.Background()
	hook := newHookSink(t)
	e.saveChannel(t, "/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"n8n"}, "enabled": {"on"}, "webhook_format": {"json"}, "webhook_url": {hook.URL}})
	if r, _ := e.b.postCode("/settings/alerts/rules", url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {channelID(t, e, "n8n")}}); flashOf(r) != "Rule saved." {
		t.Fatal(flashOf(r))
	}
	raise := func(typ string, n int) {
		for i := range n {
			e.ts.srv.RaiseAlert(typ, fmt.Sprint(i), e.id, 0, fmt.Sprintf("host-with-a-long-name-%03d.example.org is offline", i), "x")
		}
	}
	raise("agent-offline", 300)
	raise("patch-failed", 10) // few enough to be told one by one
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(time.Second))
	msgs := ntfyWith(e.ntfy, "is offline")
	if len(msgs) != 11 {
		t.Fatalf("%d messages", len(msgs))
	}
	m := msgs[0]
	if m.Title != "host-with-a-long-name-000.example.org is offline, and 299 more" || !strings.HasPrefix(m.Message, "300 alerts at once:\n\nhost-with-a-long-name-000") ||
		!strings.Contains(m.Message, "more, on the Alerts page") || !strings.HasSuffix(m.Click, "/alerts") || m.Priority != 4 {
		t.Errorf("%+v", m)
	}
	if n := len(hook.got()); n != 310 {
		t.Errorf("%d webhook calls", n)
	}
	n := 0
	if err := e.ts.st.DB().QueryRow(`SELECT count(*) FROM alerts WHERE state = 'sent' AND type IN ('agent-offline', 'patch-failed')`).Scan(&n); err != nil || n != 310 {
		t.Errorf("%d alerts sent, %v", n, err)
	}
}

// TestAlertPace: alerts that keep coming all day, like a security update that
// reaches one host after the other, become one message an hour.
func TestAlertPace(t *testing.T) {
	e := setupM6(t)
	ctx := context.Background()
	hook := newHookSink(t)
	e.saveChannel(t, "/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"n8n"}, "enabled": {"on"}, "webhook_format": {"json"}, "webhook_url": {hook.URL}})
	if r, _ := e.b.postCode("/settings/alerts/rules", url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {channelID(t, e, "n8n")}}); flashOf(r) != "Rule saved." {
		t.Fatal(flashOf(r))
	}
	// One raised alert tells which channels its kind goes to.
	e.ts.srv.RaiseAlert("security-updates", "first", e.id, 0, "first", "x")
	l, err := e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "security-updates"}, 1)
	if err != nil || len(l) != 1 || len(l[0].Deliveries) != 2 {
		t.Fatalf("%+v, %v", l, err)
	}
	channels := l[0].Deliveries
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(time.Second))
	start, raised, seen := time.Now(), 1, len(e.ntfy.Messages())
	// at is a pass some minutes later, with this many new alerts.
	at := func(minutes, n int, typ, priority string) []string {
		t.Helper()
		now := start.Add(time.Duration(minutes) * time.Minute)
		for range n {
			a := &store.Alert{Type: typ, Key: fmt.Sprint(raised), Title: fmt.Sprintf("update %d", raised), Priority: priority, State: store.AlertPending,
				CreatedAt: now, DueAt: now, Deliveries: maps.Clone(channels)}
			if err := e.ts.st.InsertAlert(ctx, a); err != nil {
				t.Fatal(err)
			}
			raised++
		}
		e.ts.srv.SendDue(ctx, now)
		var out []string
		all := e.ntfy.Messages()
		for _, m := range all[seen:] {
			out = append(out, m.Title+"|"+m.Message)
		}
		seen = len(all)
		return out
	}
	count := func(minutes, n, want int) []string {
		t.Helper()
		got := at(minutes, n, "security-updates", "default")
		if len(got) != want {
			t.Fatalf("%d new after %d minutes: %d messages, not %d: %q", n, minutes, len(got), want, got)
		}
		return got
	}
	// The first of this hour was "first". Nine more come one by one.
	for i := range 9 {
		count(1+i, 1, 1)
	}
	count(10, 1, 0)
	count(20, 30, 0)
	count(59, 1, 0)
	if m := count(61, 1, 1); !strings.HasPrefix(m[0], "update 10, and 32 more|33 alerts since ") {
		t.Errorf("%.100q", m[0])
	}
	// It goes on: everything waits for the end of the next hour.
	count(62, 1, 0)
	count(100, 600, 0)
	n := 0
	for minutes := range 3 { // more than one pass takes
		for _, m := range at(122+minutes, 0, "security-updates", "default") {
			if !strings.Contains(m, "more|") {
				t.Errorf("%.100q", m)
			}
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d messages for 601 alerts", n)
	}
	// Few in that hour: back to normal in the one after it.
	count(130, 2, 0)
	count(183, 0, 2)
	count(190, 1, 1)

	// High priority waits 5 minutes at most, urgent not at all.
	if m := at(200, 10, "agent-offline", "high"); len(m) != 10 {
		t.Errorf("%d messages, not 10", len(m))
	}
	if m := at(201, 4, "agent-offline", "high"); len(m) != 0 {
		t.Errorf("%q", m)
	}
	if m := at(206, 0, "agent-offline", "high"); len(m) != 4 {
		t.Errorf("%d messages, not 4", len(m))
	}
	for i := range 3 {
		if m := at(210+i, 9, "agent-offline", "urgent"); len(m) != 9 {
			t.Errorf("%d urgent messages, not 9", len(m))
		}
	}
	// A program gets every one of them, once and at once.
	if got := len(hook.got()); got != raised {
		t.Errorf("%d webhook calls for %d alerts", got, raised)
	}
	l, err = e.ts.st.ListAlerts(ctx, store.AlertFilter{}, 1000)
	if err != nil || len(l) < raised {
		t.Errorf("%d alerts, not %d, %v", len(l), raised, err)
	}
	for _, a := range l {
		if a.State != store.AlertLogged && a.State != store.AlertSent || a.Attempts > 2 {
			t.Errorf("%s (%s): %s after %d attempts, %v %q, due %s", a.Title, a.Type, a.State, a.Attempts, a.Deliveries, a.LastError, a.DueAt.Sub(start))
		}
	}
}

// TestDeviceLanes (P8): many devices that don't answer don't keep the
// working ones from being checked.
func TestDeviceLanes(t *testing.T) {
	defer httpd.SetDeviceTick(100 * time.Millisecond)()
	ts := startServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	n := map[string]int{}
	ts.srv.SetDeviceProbe(func(ctx context.Context, address string, count int, timeout time.Duration) (monitor.PingResult, error) {
		mu.Lock()
		n[address]++
		mu.Unlock()
		if strings.HasPrefix(address, "10.0.0.") {
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
			}
			return monitor.PingResult{}, nil
		}
		return monitor.PingResult{Received: 3, RTT: time.Millisecond}, nil
	}, nil)
	add := func(name, addr string) {
		if _, err := ts.st.DB().Exec(`INSERT INTO devices(id,name,address,kind,config,created_at) VALUES(?,?,?,'other','{"interval_sec":1,"down_after":3,"ping":true}',1)`, name, name, addr); err != nil {
			t.Fatal(err)
		}
	}
	const down, up = 90, 10
	for i := range down {
		add(fmt.Sprintf("a-down%02d", i), fmt.Sprintf("10.0.0.%d", i+1))
	}
	for i := range up {
		add(fmt.Sprintf("b-up%02d", i), fmt.Sprintf("10.0.1.%d", i+1))
	}
	done := make(chan struct{})
	go func() { ts.srv.DeviceWorker(ctx); close(done) }()
	time.Sleep(8 * time.Second)
	cancel()
	<-done
	for i := range up { // the first round takes 3 s: nobody knows yet who is down
		if c := n[fmt.Sprintf("10.0.1.%d", i+1)]; c < 3 {
			t.Errorf("working device %d: %d checks", i, c)
		}
	}
	for i := range down {
		if c := n[fmt.Sprintf("10.0.0.%d", i+1)]; c < 1 {
			t.Errorf("dead device %d: %d checks", i, c)
		}
	}
	if d, err := ts.st.DueDevices(context.Background(), true, time.Now().Add(time.Hour), 0); err != nil || len(d) != down {
		t.Errorf("%d devices known as not answering, %v", len(d), err)
	}
}

// TestStopWhileProxmoxHangs (P2): "Stop run" and "Run now" answer at once
// while Proxmox doesn't, and a stopped run patches nothing more, whatever
// its hosts were waiting for.
func TestStopWhileProxmoxHangs(t *testing.T) {
	e := setupM7(t)
	ctx, b := e.ctx, e.b
	e.guestFor(t, e.id, 101, "pve1", "qemu")
	e.pve.TaskPolls = 1
	e.sync(t)
	gid, other := createGroup(t, b, "snap"), createGroup(t, b, "other")
	b.post("/hosts/"+e.id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"}, "snapshot_fallback": {"patch"}, "snapshot_keep": {"2"}})
	stop := func(runID string) {
		t.Helper()
		r, _ := b.post("/runs/"+runID+"/stop", url.Values{})
		if !strings.HasPrefix(flashOf(r), "Run stop") {
			t.Fatalf("stop: %q", flashOf(r))
		}
	}
	ended := func(runID, detail string) {
		t.Helper()
		run := e.runToEnd(t, runID, e.h)
		rh := runHost(t, e.ts, runID, e.id)
		if run.State != store.RunStopped || !strings.Contains(run.Summary, "run stopped by admin") || rh.State != store.HostSkipped || !strings.Contains(rh.Detail, detail) {
			t.Errorf("run %s %q, host %s %q, not %q", run.State, run.Summary, rh.State, rh.Detail, detail)
		}
		if n := len(e.fake.applied); n != 0 {
			t.Fatalf("patched %d times after the stop", n)
		}
	}
	for _, x := range []struct {
		call, detail string
		fails        bool
	}{
		{"POST /api2/json/nodes/pve1/qemu/101/snapshot", "snapshot done; not patched: the run was stopped", false},
		{"GET /api2/json/cluster/resources", "run stopped by admin", true},
	} {
		waiting, answer := make(chan bool, 10), make(chan bool)
		e.pve.Do(func() {
			e.pve.OnCall = func(call string) {
				if call == x.call {
					waiting <- true
					<-answer
				}
			}
		})
		runID := runNow(t, b, gid)
		pass := make(chan bool)
		go func() { e.ts.srv.RunEngineOnce(ctx, time.Now()); close(pass) }()
		select {
		case <-waiting:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: never asked", x.call)
		}
		began := time.Now()
		stop(runID)
		b.post("/runs/"+runNow(t, b, other)+"/stop", url.Values{})
		if d := time.Since(began); d > 3*time.Second {
			t.Errorf("%s: the buttons took %s", x.call, d)
		}
		select {
		case <-pass:
			t.Fatalf("%s: the engine didn't wait", x.call)
		default:
		}
		if x.fails {
			e.pve.Do(func() { delete(e.pve.Guests, 101) })
		}
		e.pve.Do(func() { e.pve.OnCall = nil })
		close(answer)
		<-pass
		ended(runID, x.detail)
	}

	// The last host is taking its snapshot when the admin stops the run.
	e.guestFor(t, e.id, 101, "pve1", "qemu")
	e.sync(t)
	runID := runNow(t, b, gid)
	e.ts.srv.RunEngineOnce(ctx, time.Now())
	if rh := runHost(t, e.ts, runID, e.id); rh.State != store.HostSnapshotting {
		t.Fatalf("%s %s", rh.State, rh.Detail)
	}
	stop(runID)
	ended(runID, "snapshot done; not patched")
}

// TestDoubleClick (F4): clicks at the same moment queue one job.
func TestDoubleClick(t *testing.T) {
	e := setupM4(t)
	if err := e.ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.b.get("/hosts/" + e.id)
	for path, form := range map[string]url.Values{
		"/hosts/" + e.id + "/jobs":      {"action": {"reboot-now"}},
		"/hosts/" + e.id + "/inventory": {},
	} {
		form.Set("csrf", e.b.csrf)
		n := burst(t, e.b, path, 12, func(int) url.Values { return form }, "queued;", "requested;", "already")
		if n["queued;"]+n["requested;"] != 1 || n["already"] != 11 {
			t.Errorf("%s: %v", path, n)
		}
	}
	var jobs int
	_ = e.ts.st.DB().QueryRow(`SELECT count(*) FROM jobs WHERE type IN ('reboot', 'inventory')`).Scan(&jobs)
	if jobs != 2 {
		t.Errorf("%d jobs", jobs)
	}
}

// TestSettingsDuringGitHubCheck (F3): a check doesn't undo what an admin
// changes while it runs, and says nothing about another repository.
func TestSettingsDuringGitHubCheck(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	asked, answer := make(chan bool, 10), make(chan bool)
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- true
		<-answer
		_, _ = w.Write([]byte(`[]`))
	}))
	defer src.Close()
	ts.srv.SetGitHubClient(src.Client())
	b.post("/updates/github", url.Values{"enabled": {"1"}, "repo": {"acme/minirmm"}})
	ghSetAPI(t, ts, src.URL)
	setting := func() string {
		t.Helper()
		raw, err := ts.st.GetSetting(ctx, "updates.github")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	check := func(change url.Values) string {
		t.Helper()
		done := make(chan bool)
		go func() { _, _ = ts.srv.FetchGitHub(ctx); close(done) }()
		<-asked
		if _, err := ts.srv.FetchGitHub(ctx); err == nil || !strings.Contains(err.Error(), "already running") {
			t.Errorf("a second check at the same time: %v", err)
		}
		if r, _ := b.post("/updates/github", change); flashOf(r) != "GitHub release fetch saved." {
			t.Fatal(flashOf(r))
		}
		answer <- true
		<-done
		return setting()
	}
	if s := check(url.Values{"repo": {"acme/minirmm"}}); !strings.Contains(s, `"enabled":false`) || !strings.Contains(s, "nothing new") {
		t.Errorf("turned off during the check: %s", s)
	}
	if s := check(url.Values{"enabled": {"1"}, "repo": {"other/project"}}); !strings.Contains(s, "other/project") || strings.Contains(s, "nothing new") {
		t.Errorf("another repository during the check: %s", s)
	}
}

// TestSyncFromNodeAgents (F2): "Sync now" works with node agents too.
func TestSyncFromNodeAgents(t *testing.T) {
	cl := pvesim.New("homelab", 2)
	cl.QDevice = true
	e := setupM8(t, cl)
	guest, err := e.ts.st.GetAgent(e.ctx, e.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(guest.MACs) == 0 {
		t.Skip("this machine reports no MAC address to match on")
	}
	cl.AddGuest(&pvesim.Guest{VMID: 120, Type: "qemu", Name: "app", Node: "pve2", MaxMem: 1 << 30,
		Config: map[string]any{"net0": "virtio=" + strings.ToUpper(guest.MACs[0]) + ",bridge=vmbr0"}})
	if r, _ := e.b.post("/proxmox/sync", url.Values{}); !strings.Contains(flashOf(r), "not set up") {
		t.Errorf("not set up: %q", flashOf(r))
	}
	if r, _ := e.b.post("/settings/proxmox", url.Values{"method": {"agent"}, "retention_days": {"7"}}); !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Fatal(flashOf(r))
	}
	e.b.post("/cluster/refresh", url.Values{})
	e.round(t)
	r, _ := e.b.post("/proxmox/sync", url.Values{})
	if f := flashOf(r); !strings.HasPrefix(f, "Synced from the node agents' last reports: ") || !strings.HasSuffix(f, " 1 hosts mapped.") {
		t.Errorf("sync: %q", f)
	}
	if a, _ := e.ts.st.GetAgent(e.ctx, e.id); a.PVEVMID != 120 {
		t.Errorf("not mapped: %+v", a.PVEVMID)
	}
}

// TestCleanUpReleases (C1): the newest three versions of the agent stay per
// platform, with what is being installed; a withdrawn one doesn't count.
// GitHub's older ones aren't fetched again.
func TestCleanUpReleases(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	versions := func() string {
		t.Helper()
		all, err := ts.st.ListReleases(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var l []string
		for _, r := range all {
			l = append(l, r.Version)
			if _, err := os.Stat(releases.Path(ts.dataDir, r.SHA256)); err != nil {
				t.Errorf("%s: %v", r.Version, err)
			}
		}
		files, _ := filepath.Glob(filepath.Join(releases.Dir(ts.dataDir), "*"))
		if len(files) != len(all) {
			t.Errorf("%d files for %d releases: %v", len(files), len(all), files)
		}
		return strings.Join(l, " ")
	}
	a := newFakeAgent(t, ts, "old", "0.9.1", "", "02:00:00:00:31:01")
	a.checkin()
	for _, v := range []string{"0.9.2", "0.9.3"} {
		importSigned(t, b, v)
	}
	if r, _ := b.post("/hosts/"+a.id+"/jobs", url.Values{"action": {"update-agent"}}); !strings.Contains(flashOf(r), "queued") {
		t.Fatal(flashOf(r)) // to 0.9.3
	}
	for _, v := range []string{"0.9.4", "0.9.5", "0.9.6", "0.9.7"} {
		importSigned(t, b, v)
	}
	if _, err := ts.st.WithdrawRelease(ctx, "0.9.6"); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(releases.Dir(ts.dataDir), ".upload-123")
	fresh := filepath.Join(releases.Dir(ts.dataDir), ".upload-456")
	for _, f := range []string{left, fresh} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(left, old, old); err != nil {
		t.Fatal(err)
	}
	ts.srv.CleanUpOnce(ctx, time.Now())
	if _, err := os.Stat(left); err == nil {
		t.Error("the leftover of a crash is still there")
	}
	if err := os.Remove(fresh); err != nil {
		t.Errorf("a file that is being written was deleted: %v", err)
	}
	if v := versions(); v != "0.9.7 0.9.6 0.9.5 0.9.4 0.9.3" {
		t.Errorf("kept %s", v)
	}
	a.checkin()
	if !a.update(true) {
		t.Error("no update job")
	}
	ts.srv.CleanUpOnce(ctx, time.Now())
	if v := versions(); v != "0.9.7 0.9.6 0.9.5 0.9.4" {
		t.Errorf("after the update: kept %s", v)
	}

	// GitHub offers 0.9.3 and 0.9.5: the first is too old, the second there.
	var binaries atomic.Int32
	plat := strings.ReplaceAll(agent.Platform(), "/", "-")
	var src *httptest.Server
	src = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/releases") {
			var out []string
			for _, v := range []string{"0.9.5", "0.9.3"} {
				var assets []string
				for _, ext := range []string{"", ".manifest.json", ".sig"} {
					assets = append(assets, fmt.Sprintf(`{"name": "minirmm-agent-%s%s", "size": 9, "browser_download_url": "%s/%s/%s"}`, plat, ext, src.URL, v, ext))
				}
				out = append(out, fmt.Sprintf(`{"tag_name": "v%s", "assets": [%s]}`, v, strings.Join(assets, ",")))
			}
			_, _ = fmt.Fprintf(w, "[%s]", strings.Join(out, ","))
			return
		}
		v, ext, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		bin := fakeBinary(v)
		man, sig := signRelease(t, testReleasePriv, v, agent.Platform(), bin)
		switch ext {
		case "":
			binaries.Add(1)
			_, _ = w.Write(bin)
		case ".sig":
			_, _ = w.Write(sig)
		default:
			_, _ = w.Write(man)
		}
	}))
	defer src.Close()
	ts.srv.SetGitHubClient(src.Client())
	b.post("/updates/github", url.Values{"enabled": {"1"}, "repo": {"acme/minirmm"}})
	ghSetAPI(t, ts, src.URL)
	if msg, err := ts.srv.FetchGitHub(ctx); err != nil || !strings.HasPrefix(msg, "nothing new") || binaries.Load() != 0 {
		t.Errorf("GitHub: %s, %v, %d binaries opened", msg, err, binaries.Load())
	}
}

// TestNextCleanUp: an upgraded server waits a day before it deletes anything
// for the first time, and a restart doesn't bring the next clean-up forward.
func TestNextCleanUp(t *testing.T) {
	ts, _ := m9Setup(t)
	ctx := context.Background()
	start := time.Now()
	next := func(after, want time.Duration) {
		t.Helper()
		if d := ts.srv.NextCleanUp(ctx, start.Add(after)).Round(time.Minute); d != want {
			t.Errorf("%s after the first start: %s, not %s", after, d, want)
		}
	}
	next(0, 24*time.Hour)
	next(5*time.Hour, 19*time.Hour)
	next(72*time.Hour, 5*time.Minute)
	ts.srv.CleanUpOnce(ctx, start.Add(73*time.Hour))
	next(75*time.Hour, 22*time.Hour)
}

// TestSilentRegistry: a registry that can't be reached holds up a pass for
// two images, not for all of its images.
func TestSilentRegistry(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	var asked atomic.Int32
	ts.srv.SetRegistry(&registry.Client{HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		asked.Add(1)
		if strings.HasPrefix(r.URL.Host, "ghcr.io") {
			return nil, errors.New("no route to host")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Docker-Content-Digest": {"sha256:" + strings.Repeat("b", 64)}}, Body: http.NoBody}, nil
	})}})
	b.post("/containers", url.Values{"enabled": {"1"}})
	a := newFakeAgent(t, ts, "docker", "0.20.0", "", "02:00:00:00:61:01")
	inv := &api.Inventory{CollectedAt: time.Now(), Docker: true}
	for i := range 6 {
		for _, reg := range []string{"ghcr.io", "quay.io"} {
			inv.Containers = append(inv.Containers, api.Container{Name: fmt.Sprint(reg, i), Image: fmt.Sprintf("%s/x/app%d", reg, i), Digests: []string{"sha256:" + strings.Repeat("a", 64)}})
		}
	}
	if err := a.c.SendInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int32{2 + 6, 2, 2, 0} {
		asked.Store(0)
		if err := ts.srv.ImagesOnce(ctx, time.Now(), false); err != nil {
			t.Fatal(err)
		}
		if asked.Load() != want {
			t.Errorf("asked %d times, not %d", asked.Load(), want)
		}
	}
	if _, body := b.get("/hosts/" + a.id + "?tab=containers"); !strings.Contains(body, "no answer: no route to host") {
		t.Error("the page doesn't say why")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
