package httpd_test

// End-to-end test of milestone 1 over real TLS on 127.0.0.1: enrollment with
// CA pinning, mutual TLS check-in, job delivery through the journal,
// certificate renewal, token checks, revocation and re-enrollment.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	agentcfg "github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/config"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
	"github.com/sentinel-communications/minirmm-open/internal/server/secrets"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/tunnel/tunneltest"
)

type testServer struct {
	srv       *httpd.Server // not Run(): tests drive the engines themselves
	dataDir   string
	st        *store.Store
	ca        *pki.CA
	box       *secrets.Box
	agentAddr string
	adminAddr string
	// Tunnel path: agents reach tunnelURL (TLS from tunnelCA, like
	// Cloudflare's public certificate), the fake edge checks the service
	// token and forwards to the server's TunnelHandler with an Access JWT.
	tunnelURL    string
	tunnelCA     *x509.CertPool
	tunnelOrigin string // the tunnel listener itself, plain HTTP (what cloudflared talks to)
	cf           *tunneltest.Cloudflare
	// onAgent sees every request of an agent first; true: it answered.
	onAgent atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
}

// serverCtx is for what a test does as the server.
var serverCtx = store.AsServer(context.Background())

func startServer(t *testing.T) *testServer {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.DataDir = dir
	cfg.Hostname = "minirmm"
	cfg.IPs = []string{"127.0.0.1"}
	cfg.AdminListen = "127.0.0.1:0"
	cfg.AgentListen = "127.0.0.1:0"
	cfg.CAPermittedNets = []string{"127.0.0.0/8"}
	cfg.ReleasePubKey = config.KeyList(testReleasePub)
	if err := cfg.Resolve(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "minirmm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ca, _, err := pki.LoadOrCreate(filepath.Join(dir, "pki"), pki.Options{PermittedDNS: cfg.CAPermittedDNS, PermittedNets: cfg.PermittedNets()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.EnsureServerCert(cfg.CertDNSNames(), cfg.CertIPs()); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	box, err := secrets.New(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg.TunnelListen = "127.0.0.1:0"
	srv, err := httpd.New(&cfg, st, ca, box, log)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAgentLimits(100000, 100000) // tests do many rounds in a moment
	if limitedRun() {                  // make test-tenant
		srv.LimitAdmins(1)
	}
	cf := tunneltest.New()
	t.Cleanup(cf.Close)
	srv.SetAccessVerifier(cf.Verifier())
	origin := httptest.NewServer(srv.TunnelHandler())
	t.Cleanup(origin.Close)
	edge := httptest.NewTLSServer(cf.Edge(srv.TunnelHandler()))
	t.Cleanup(edge.Close)
	tunnelCA := x509.NewCertPool()
	tunnelCA.AddCert(edge.Certificate())
	serve := func(h http.Handler, tc *tls.Config) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hs := &http.Server{Handler: h, TLSConfig: tc, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
		httpd.SetTimeouts(hs)
		go hs.ServeTLS(ln, "", "")
		t.Cleanup(func() { hs.Close() })
		return ln.Addr().String()
	}
	ts := &testServer{
		st:           st,
		ca:           ca,
		box:          box,
		srv:          srv,
		dataDir:      dir,
		adminAddr:    serve(srv.AdminHandler(), srv.AdminTLSConfig()),
		tunnelURL:    edge.URL,
		tunnelCA:     tunnelCA,
		tunnelOrigin: origin.URL,
		cf:           cf,
	}
	agents := srv.AgentHandler()
	ts.agentAddr = serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f := ts.onAgent.Load(); f != nil && (*f)(w, r) {
			return
		}
		agents.ServeHTTP(w, r)
	}), srv.AgentTLSConfig())
	return ts
}

func newAgent(t *testing.T, ts *testServer, fp string) *client.Client {
	t.Helper()
	cfg := agentcfg.Defaults()
	cfg.Server = ts.agentAddr
	cfg.CAFingerprint = fp
	cfg.StateDir = t.TempDir()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(&cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	c.SetTunnelRootCAs(ts.tunnelCA)
	agentCfgs[c] = &cfg
	return c
}

func TestAgentLifecycle(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	fp := ts.ca.RootFingerprint()

	tok, _, err := ts.st.CreateEnrollToken(ctx, "test", 0, 1, time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}

	// A wrong pin must refuse the server before anything is sent.
	bad := newAgent(t, ts, strings.Repeat("ab", 32))
	if _, err := bad.Enroll(ctx, tok, testFacts("test")); err == nil || !strings.Contains(err.Error(), "pinned CA") {
		t.Fatalf("enroll with wrong pin: %v", err)
	}

	// Enroll.
	c := newAgent(t, ts, fp)
	resp, err := c.Enroll(ctx, tok, testFacts("test"))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	agentID := resp.AgentID

	// The single-use token is gone.
	c2 := newAgent(t, ts, fp)
	if _, err := c2.Enroll(ctx, tok, testFacts("test")); !client.IsCode(err, api.CodeBadToken) {
		t.Fatalf("reused token: %v", err)
	}

	// Check in; facts land in the store.
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatalf("checkin: %v", err)
	}
	a, err := ts.st.GetAgent(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	if a.LastSeen.IsZero() || a.Hostname == "" || a.MemTotalKB == 0 {
		t.Fatalf("facts not stored: %+v", a)
	}

	// Jobs: one on the list but not implemented yet, one not on the list.
	j, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runner := jobs.NewRunner(j, slog.New(slog.NewTextHandler(io.Discard, nil)), false, func() bool { return false }, "test")
	scanID, _ := ts.st.QueueJob(ctx, agentID, "scan", nil, "test")
	shellID, _ := ts.st.QueueJob(ctx, agentID, "shell", map[string]string{"cmd": "id"}, "test")
	pveID, _ := ts.st.QueueJob(ctx, agentID, "pve-maintenance", nil, "test")
	cr, err := c.Checkin(ctx, testFacts("test"))
	if err != nil || len(cr.Jobs) != 3 {
		t.Fatalf("checkin jobs: %v %+v", err, cr)
	}
	for _, job := range cr.Jobs {
		res := runner.Run(ctx, job)
		if res == nil {
			t.Fatalf("no result for %s", job.Type)
		}
		if err := c.SendResult(ctx, *res); err != nil {
			t.Fatalf("send result: %v", err)
		}
		// Sending twice is harmless.
		if err := c.SendResult(ctx, *res); err != nil {
			t.Fatalf("duplicate result: %v", err)
		}
		// Running the same job again must not execute it.
		_ = j.Ack(job.ID)
		if again := runner.Run(ctx, job); again == nil || again.FinishedAt != res.FinishedAt {
			t.Fatalf("job %s ran twice", job.ID)
		}
	}
	for id, want := range map[string]string{scanID: api.JobUnsupported, shellID: api.JobUnsupported, pveID: api.JobFailed} {
		row, _ := ts.st.GetJob(ctx, id)
		if row.Status != want {
			t.Fatalf("job %s (%s) status %s, want %s: %s", id, row.Type, row.Status, want, row.Output)
		}
	}
	if cr, _ := c.Checkin(ctx, testFacts("test")); len(cr.Jobs) != 0 {
		t.Fatalf("finished jobs redelivered: %+v", cr.Jobs)
	}

	// Result for a job that is not ours: 410.
	if err := c.SendResult(ctx, api.JobResult{JobID: "nosuchjob", Attempt: 1, Status: api.JobDone}); !client.IsStatus(err, http.StatusGone) {
		t.Fatalf("stale result: %v", err)
	}

	// Renew: new serial, still works.
	oldSerial := pki.SerialHex(c.Identity().Leaf().SerialNumber)
	if err := c.Renew(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}
	newSerial := pki.SerialHex(c.Identity().Leaf().SerialNumber)
	if newSerial == oldSerial {
		t.Fatal("serial unchanged after renewal")
	}
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatalf("checkin after renew: %v", err)
	}
	if a, _ := ts.st.GetAgent(ctx, agentID); a.CertSerial != newSerial {
		t.Fatalf("server serial %s, want %s", a.CertSerial, newSerial)
	}

	// A different agent's valid certificate with this agent's ID header must
	// fail: the token belongs to another identity.
	other := newAgent(t, ts, fp)
	tok2, _, _ := ts.st.CreateEnrollToken(ctx, "other", 0, 1, time.Hour, "test")
	if _, err := other.Enroll(ctx, tok2, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	otherID := other.Identity().AgentID
	other.Identity().Token = c.Identity().Token // wrong token for this certificate
	if _, err := other.Checkin(ctx, testFacts("test")); !client.IsCode(err, api.CodeBadToken) {
		t.Fatalf("token from another agent: %v", err)
	}

	// Revoke: the agent is refused at once.
	if err := ts.st.RevokeAgent(ctx, agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Checkin(ctx, testFacts("test")); !client.IsCode(err, api.CodeRevoked) {
		t.Fatalf("checkin after revoke: %v", err)
	}

	// Re-enrolling a revoked agent gives it a new ID.
	tok3, _, _ := ts.st.CreateEnrollToken(ctx, "again", 0, 1, time.Hour, "test")
	resp3, err := c.Enroll(ctx, tok3, testFacts("test"))
	if err != nil {
		t.Fatalf("re-enroll after revoke: %v", err)
	}
	if resp3.AgentID == agentID || resp3.AgentID == otherID {
		t.Fatal("revoked agent got its old ID back")
	}
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatalf("checkin after re-enroll: %v", err)
	}

	// Re-enrolling a healthy agent keeps its ID.
	good := newAgent(t, ts, fp)
	tok4, _, _ := ts.st.CreateEnrollToken(ctx, "g", 0, 0, time.Hour, "test") // unlimited uses
	r4, err := good.Enroll(ctx, tok4, testFacts("test"))
	if err != nil {
		t.Fatal(err)
	}
	r5, err := good.Enroll(ctx, tok4, testFacts("test"))
	if err != nil {
		t.Fatal(err)
	}
	if r4.AgentID != r5.AgentID {
		t.Fatalf("re-enroll changed ID %s -> %s", r4.AgentID, r5.AgentID)
	}

	// Audit: an enrollment token alone does not take over another agent's
	// ID. evil holds a valid token and good's ID, but not good's agent token.
	evil := newAgent(t, ts, fp)
	if _, err := evil.Enroll(ctx, tok4, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	evil.Identity().AgentID = r5.AgentID
	r6, err := evil.Enroll(ctx, tok4, testFacts("test"))
	if err != nil {
		t.Fatal(err)
	}
	if r6.AgentID == r5.AgentID {
		t.Fatal("enrollment token alone took over another agent's ID")
	}
	if _, err := good.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatalf("real agent refused after a takeover attempt: %v", err)
	}
}

func TestAgentEndpointsNeedClientCert(t *testing.T) {
	ts := startServer(t)
	roots := x509Pool(ts)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}}}
	resp, err := hc.Post("https://"+ts.agentAddr+"/api/agent/checkin", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("checkin without client cert: %d", resp.StatusCode)
	}
	// The admin UI is not served on the agent listener.
	resp, err = hc.Get("https://" + ts.agentAddr + "/hosts")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("admin page on agent listener: %d", resp.StatusCode)
	}
}

func TestAdminLogin(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	hash, _ := auth.HashPassword("correct horse battery")
	if err := ts.st.CreateUser(ctx, "admin", hash); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, ts)
	base := b.base
	hc := b.hc

	// Not logged in: redirected to the login page.
	resp, err := hc.Get(base + "/hosts")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("expected redirect to /login, got %s", resp.Request.URL)
	}

	post := func(path string, form url.Values, origin string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Cross-origin login is refused.
	if r := post("/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}, "https://evil.example"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin login: %d", r.StatusCode)
	}
	// What browsers send: Sec-Fetch-Site decides; "Origin: null" alone
	// (no Referer) is refused. (A real browser got "cross-origin request
	// refused" on every form while the server sent Referrer-Policy:
	// no-referrer, which makes browsers send Origin: null.)
	browserPost := func(site, origin string) int {
		req, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader("username=admin&password=wrong+password%21%21"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := browserPost("same-origin", "null"); c != http.StatusUnauthorized {
		t.Fatalf("same-origin browser post refused: %d", c)
	}
	if c := browserPost("cross-site", base); c != http.StatusForbidden {
		t.Fatalf("cross-site browser post: %d", c)
	}
	if c := browserPost("", "null"); c != http.StatusForbidden {
		t.Fatalf("Origin: null without Sec-Fetch-Site: %d", c)
	}
	if rp := resp.Header.Get("Referrer-Policy"); rp != "same-origin" {
		t.Fatalf("Referrer-Policy %q", rp)
	}
	// Wrong password.
	if r := post("/login", url.Values{"username": {"admin"}, "password": {"wrong password!!"}}, base); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", r.StatusCode)
	}
	// Right password, then TOTP setup (first login).
	b.loginFirst("admin", "correct horse battery")
	// POST without the CSRF token is refused.
	if r := post("/enroll/tokens", url.Values{"label": {"x"}}, base); r.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF: %d", r.StatusCode)
	}
	// The enroll page renders the one-liner pieces.
	_, body := b.get("/enroll")
	if !strings.Contains(body, pki.FormatFingerprint(ts.ca.RootFingerprint())) {
		t.Fatal("enroll page lacks the CA fingerprint")
	}
	csrf := b.csrf
	r := post("/enroll/tokens", url.Values{"csrf": {csrf}, "label": {"web01"}, "uses": {"1"}, "ttl": {"1h"}}, base)
	bb, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !strings.Contains(string(bb), "--pinnedpubkey") || !strings.Contains(string(bb), "mre_") {
		t.Fatalf("token creation page: %d", r.StatusCode)
	}
	// The Windows commands: install.ps1 over the pinned connection, the
	// token only in the one-liner, never in the remoting loop.
	page := html.UnescapeString(string(bb))
	tokRE := regexp.MustCompile(`mre_[A-Za-z0-9_-]+`)
	win := regexp.MustCompile(`(?s)One Windows host.*?<pre class="copy">(.*?)</pre>`).FindStringSubmatch(page)
	loop := regexp.MustCompile(`(?s)Many Windows hosts.*?<pre class="copy">(.*?)</pre>`).FindStringSubmatch(page)
	if win == nil || loop == nil {
		t.Fatal("enroll page lacks the Windows commands")
	}
	for _, w := range []string{`curl.exe -fsSk --pinnedpubkey "sha256//`, `/dl/install.ps1`, `-ExecutionPolicy Bypass -File "$env:ProgramFiles\minirmm-install.ps1"`, "-CaFp " + ts.ca.RootFingerprint()} {
		if !strings.Contains(win[1], w) {
			t.Errorf("Windows one-liner lacks %q:\n%s", w, win[1])
		}
	}
	if !tokRE.MatchString(win[1]) || tokRE.MatchString(loop[1]) || !strings.Contains(loop[1], "Read-Host 'Enrollment token' -AsSecureString") {
		t.Errorf("token placement:\n%s\n%s", win[1], loop[1])
	}

	// A bulk token for N hosts: the page shows the use count, the curl setup
	// commands and the SSH loop, and the store allows exactly N enrollments.
	r = post("/enroll/tokens", url.Values{"csrf": {csrf}, "label": {"batch"}, "uses": {"3"}, "ttl": {"720h"}}, base)
	bb, _ = io.ReadAll(r.Body)
	r.Body.Close()
	page = html.UnescapeString(string(bb))
	for _, want := range []string{"3 uses", "apk add -q curl", "hosts.txt", "read -r MINIRMM_ENROLL_TOKEN", "already enrolled"} {
		if !strings.Contains(page, want) {
			t.Fatalf("bulk token page lacks %q", want)
		}
	}
	if strings.Count(page, "mre_") != 2 { // the Linux and Windows one-liners
		t.Fatal("the SSH loop and the remoting loop must not embed the token")
	}
	toks, _ := ts.st.ListEnrollTokens(ctx)
	if !toks[0].UsesLeft.Valid || toks[0].UsesLeft.Int64 != 3 || time.Until(toks[0].ExpiresAt) < 29*24*time.Hour {
		t.Fatalf("bulk token stored as %+v", toks[0])
	}

	// Bad use counts are refused.
	for _, bad := range []string{"-1", "abc", "10001"} {
		r = post("/enroll/tokens", url.Values{"csrf": {csrf}, "uses": {bad}, "ttl": {"1h"}}, base)
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("uses=%s: status %d", bad, r.StatusCode)
		}
	}
}

func TestBulkTokenUses(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	tok, _, err := ts.st.CreateEnrollToken(ctx, "bulk", 0, 3, time.Hour, "test")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := ts.st.ConsumeEnrollToken(ctx, tok); err != nil {
			t.Fatalf("use %d: %v", i+1, err)
		}
	}
	if _, _, err := ts.st.ConsumeEnrollToken(ctx, tok); err != store.ErrTokenInvalid {
		t.Fatalf("fourth use: %v", err)
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}

// A server reinstalled with a new CA (its data was lost): agents enrolled
// with the old one re-run the installer, which enrolls with --force. The old
// identity and CA copy used to stop the client from loading ("refusing to
// run"); now they are set aside and the agent enrolls fresh.
func TestEnrollWithReplacedServer(t *testing.T) {
	ctx := serverCtx
	oldSrv, newSrv := startServer(t), startServer(t)
	stateDir := t.TempDir()
	cfgFor := func(ts *testServer) *agentcfg.Config {
		c := agentcfg.Defaults()
		c.Server, c.CAFingerprint, c.StateDir = ts.agentAddr, ts.ca.RootFingerprint(), stateDir
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	enroll := func(ts *testServer) *client.Client {
		t.Helper()
		c, err := client.New(cfgFor(ts), log)
		if err != nil {
			t.Fatal(err)
		}
		tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 1, time.Hour, "test")
		if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
			t.Fatalf("enroll: %v", err)
		}
		if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
			t.Fatalf("checkin: %v", err)
		}
		return c
	}
	enroll(oldSrv)

	newCfg := cfgFor(newSrv)
	if _, err := client.New(newCfg, log); err == nil || !strings.Contains(err.Error(), "refusing to run") {
		t.Fatalf("setup: the old CA copy should block the client: %v", err)
	}
	// Without --force: refused, nothing moved.
	if _, err := client.PrepareEnroll(stateDir, newCfg.CAFingerprint, false); err == nil || !strings.Contains(err.Error(), "enrolled with another server") {
		t.Fatalf("without force: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "identity.json")); err != nil {
		t.Fatal("identity moved without --force")
	}
	// Same server: nothing to do.
	if old, err := client.PrepareEnroll(stateDir, oldSrv.ca.RootFingerprint(), true); err != nil || old != "" {
		t.Fatalf("same server: %q %v", old, err)
	}
	// With --force: set aside, then a fresh enrollment works.
	old, err := client.PrepareEnroll(stateDir, newCfg.CAFingerprint, true)
	if err != nil || old != oldSrv.ca.RootFingerprint() {
		t.Fatalf("with force: %q %v", old, err)
	}
	for _, f := range []string{"identity.json.replaced", "ca.crt.replaced"} {
		if _, err := os.Stat(filepath.Join(stateDir, f)); err != nil {
			t.Fatalf("%s not kept: %v", f, err)
		}
	}
	enroll(newSrv)
	if got, _ := client.EnrolledCA(stateDir); got != newSrv.ca.RootFingerprint() {
		t.Fatalf("CA copy after re-enroll: %s", got)
	}
}
