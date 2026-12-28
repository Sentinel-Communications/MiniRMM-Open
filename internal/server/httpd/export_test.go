package httpd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/registry"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// SetRollTiming changes how often a rolling run polls health and how long
// it waits (tests).
func SetRollTiming(poll, max time.Duration) (restore func()) {
	op, om := rollPoll, rollWaitMax
	rollPoll, rollWaitMax = poll, max
	return func() { rollPoll, rollWaitMax = op, om }
}

// SetSlowPass changes how long a pass waits for Proxmox (tests).
func SetSlowPass(d time.Duration) (restore func()) {
	o := slowPass
	slowPass = d
	return func() { slowPass = o }
}

// SetServerProtocol pretends the server speaks protocol p (tests).
func SetServerProtocol(p int) (restore func()) {
	o := serverProtocol
	serverProtocol = p
	return func() { serverProtocol = o }
}

// HTTPSRedirectsOnly is the GitHub client's redirect check (audit F5).
var HTTPSRedirectsOnly = httpsRedirectsOnly

// SafeNext is the post-login redirect check (audit F6).
var SafeNext = safeNext

// Safely runs f the way the background loops run a pass (audit round 2).
func (s *Server) Safely(name string, f func()) { s.safely(name, f) }

// RaiseAlert raises an alert the way the server does (tests).
func (s *Server) RaiseAlert(typ, key, agentID string, groupID int64, title, body string) {
	s.raise(serverCtx, alertIn{Type: typ, Key: key, AgentID: agentID, GroupID: groupID, Title: title, Body: body, Path: "/alerts"})
}

// SaveNodeFacts takes a node agent's facts as the agent API does (tests).
func (s *Server) SaveNodeFacts(ctx context.Context, agentID string, f *api.PVEFacts) error {
	return s.saveNodeFacts(ctx, agentID, f)
}

// NodeHeld is what the update of a node's agent waits for (tests).
func (s *Server) NodeHeld(ctx context.Context, agentID string) (string, error) {
	return s.nodeHeld(ctx, agentID)
}

// SendDue is an alert pass without the checks.
func (s *Server) SendDue(ctx context.Context, now time.Time) { s.alertPass(ctx, now, false) }

// OfflineExpected exposes offlineExpected.
func (s *Server) OfflineExpected(ctx context.Context, a *store.Agent) (string, error) {
	return s.offlineExpected(ctx, a)
}

// JobLimit is jobLimit (tests).
var JobLimit = jobLimit

// SetWebProbe replaces the website check.
func (s *Server) SetWebProbe(f func(context.Context, monitor.WebCheck) monitor.WebResult) {
	s.devProbe.web = f
}

// SetRegistry replaces the container registries, and asks without waiting.
func (s *Server) SetRegistry(c *registry.Client) { s.registry, imageGap = c, 0 }

// OutdatedContainers is what the weekly report says of them.
func (s *Server) OutdatedContainers(ctx context.Context) (n, hosts int, err error) {
	return s.outdatedContainers(ctx)
}

// SetVulnSource replaces where vulnerability lists come from.
func (s *Server) SetVulnSource(url func(string) string, c *http.Client) {
	s.vulnURL, s.vulnHTTP = url, c
}

// SetDeviceProbe replaces the network part of device checks; nil keeps the
// real one.
func (s *Server) SetDeviceProbe(ping func(ctx context.Context, address string, count int, timeout time.Duration) (monitor.PingResult, error),
	collect func(ctx context.Context, address, kind string, c monitor.Creds, q []monitor.Query, prev *monitor.Reading) (*monitor.Reading, error)) {
	if ping != nil {
		s.devProbe.ping = ping
	}
	if collect != nil {
		s.devProbe.collect = collect
	}
}

// SetConsoleTimings shortens the console's waits.
func SetConsoleTimings(dial, tick time.Duration) (restore func()) {
	a, b := consoleDialWait, consoleTick
	consoleDialWait, consoleTick = dial, tick
	return func() { consoleDialWait, consoleTick = a, b }
}

// AgeConsoles makes every live session look idle for d longer.
func (s *Server) AgeConsoles(d time.Duration) {
	s.consoles.mu.Lock()
	defer s.consoles.mu.Unlock()
	for _, c := range s.consoles.live {
		c.lastInput.Add(-int64(d))
	}
}

func (s *Server) LiveConsoles() int {
	s.consoles.mu.Lock()
	defer s.consoles.mu.Unlock()
	return len(s.consoles.live)
}

func (s *Server) PruneConsoles(now time.Time) { s.pruneConsoles(serverCtx, now) }

var NewRecorder = newRecorder

func (r *recorder) Output(b []byte)      { r.output(b) }
func (r *recorder) Close() (int64, bool) { return r.close() }

func (s *Server) StopConsoles() { s.consoles.shutdown() }

// SetServiceAfter changes how long a service must stay failed (tests).
func SetServiceAfter(d time.Duration) (restore func()) {
	o := serviceAfter
	serviceAfter = d
	return func() { serviceAfter = o }
}

// The tests' agents report the machine they run on, which is also the
// test server's: give the server another machine ID unless a test says.
func init() { ownMachineID = func() string { return "minirmm-test-server" } }

// SetOwnMachineID sets the server's own machine ID for a test.
func SetOwnMachineID(id string) func() {
	old := ownMachineID
	ownMachineID = func() string { return id }
	return func() { ownMachineID = old }
}

// SetUpgradeStatusDir moves the root side's status folder for a test.
func SetUpgradeStatusDir(d string) func() {
	old := UpgradeStatusDir
	UpgradeStatusDir = d
	return func() { UpgradeStatusDir = old }
}

// ResetLimits forgets failed codes, so a test can go on after wrong ones.
func (s *Server) ResetLimits() {
	for _, l := range []*rateLimiter{s.mfaUserMin, s.mfaUserHour, s.mfaIP, s.codeMin, s.codeHour, s.loginUser, s.loginLimit} {
		l.mu.Lock()
		clear(l.hits)
		l.mu.Unlock()
	}
}

// SetAgentLimits changes what one agent may send per minute.
func (s *Server) SetAgentLimits(checkins, reports int) {
	for l, n := range map[*rateLimiter]int{s.checkins: checkins, s.reports: reports, s.signals: reports} {
		l.mu.Lock()
		l.n = n
		l.mu.Unlock()
	}
}

// SetSendTiming changes how long one alert message and one channel's part
// of a pass may take.
func SetSendTiming(one, budget time.Duration) (restore func()) {
	a, b := sendMax, sendBudget
	sendMax, sendBudget = one, budget
	return func() { sendMax, sendBudget = a, b }
}

// SetDeviceTick changes how often devices are looked at.
func SetDeviceTick(d time.Duration) (restore func()) {
	old := deviceTick
	deviceTick = d
	return func() { deviceTick = old }
}

// DeviceWorker checks devices until ctx ends.
func (s *Server) DeviceWorker(ctx context.Context) { s.deviceWorker(ctx) }

// SetTimeouts gives a test's listener the server's own time limits.
var SetTimeouts = setTimeouts

// The limits on one agent, as the server has them.
const CheckinsPerMin, ReportsPerMin = checkinsPerMin, reportsPerMin

// AuditStranger records a refused request of someone who isn't logged in.
func (s *Server) AuditStranger(action string) {
	s.auditStranger(serverCtx, "agent", action, "", "192.0.2.1")
}

// Login does the password step from an address; "ok" or the page.
func (s *Server) Login(addr, user, password string) string {
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"username": {user}, "password": {password}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = addr
	w := httptest.NewRecorder()
	s.handleLogin(w, r.WithContext(serverCtx))
	if w.Code == http.StatusSeeOther {
		return "ok"
	}
	return w.Body.String()
}

// SetImageLimit changes the image lookups a host gets.
func SetImageLimit(s *Server, n int) (restore func()) {
	old := s.imageLimit
	s.imageLimit = newRateLimiter(n, 24*time.Hour)
	return func() { s.imageLimit = old }
}

// HangUp posts with a session, cancels the request while it is handled and
// returns what the handler sees.
func HangUp(s *Server, c *http.Cookie, csrf string) error {
	ctx, cancel := context.WithCancel(serverCtx)
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(url.Values{"csrf": {csrf}}.Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c)
	err := http.ErrAbortHandler
	s.require(rightOwn, func(_ http.ResponseWriter, r *http.Request) { cancel(); err = r.Context().Err() }).ServeHTTP(httptest.NewRecorder(), r)
	return err
}

// TakeSoon returns the devices that should be checked at once.
func (s *Server) TakeSoon() []string { return s.devSoon.take() }

// SetBackups sets up MiniRMM's own backups ("": they aren't).
func (s *Server) SetBackups(recipient string) { s.cfg.BackupRecipient = recipient }

// serverCtx is for what the server does for itself.
var serverCtx = store.AsServer(context.Background())

// A call that doesn't say for whom it reads is a mistake: not one test may
// pass over it.
func init() { store.OnNobody = func() { panic("a database call that doesn't say for whom it is") } }

// LimitAdmins limits every admin to one tenant's things, but for the pages
// of the server itself: as somebody of that tenant would see them.
func (s *Server) LimitAdmins(tenant int64) { s.asTenant = tenant }

// Route is a page or button and the right it needs.
type Route struct{ Pattern, Right string }

func (s *Server) Routes() (out []Route) {
	for _, x := range s.adminRoutes() {
		out = append(out, Route{x.pattern, string(x.right)})
	}
	return out
}

func (s *Server) SortNodes(ctx context.Context) error { return s.sortNodes(ctx) }

// RightOf is the route that serves an address, and the right it takes; ""
// if there is none.
func (s *Server) RightOf(method, path string) (pattern, want string) {
	mux, rights := http.NewServeMux(), map[string]right{}
	for _, x := range s.adminRoutes() {
		mux.Handle(x.pattern, x.handler)
		rights[x.pattern] = x.right
	}
	_, pattern = mux.Handler(httptest.NewRequest(method, path, nil))
	return pattern, string(rights[pattern])
}

// Gives is gives, for a right by its name.
func Gives(x store.Role, want string) bool { return gives(x, right(want)) }

// Whose is what the ID in a route's path is, NeedsTenant whether the route
// is for something new.
func Whose(pattern string) string  { t, _ := pathThing(pattern); return t }
func NeedsTenant() map[string]bool { return needsTenant }

func (s *Server) MatchGuests(ctx context.Context, now time.Time) error {
	return s.matchGuests(ctx, now)
}
func (s *Server) RelupSnapshot(ctx context.Context, a *store.Agent) (*store.Snapshot, string, error) {
	return s.startRelupSnapshot(ctx, ctx, a, "test", time.Now())
}
