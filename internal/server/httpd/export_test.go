package httpd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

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
	s.raise(context.Background(), alertIn{Type: typ, Key: key, AgentID: agentID, GroupID: groupID, Title: title, Body: body, Path: "/alerts"})
}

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

func (s *Server) PruneConsoles(now time.Time) { s.pruneConsoles(context.Background(), now) }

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
	for _, l := range []*rateLimiter{s.mfaUserMin, s.mfaUserHour, s.mfaIP, s.codeMin, s.codeHour} {
		l.mu.Lock()
		clear(l.hits)
		l.mu.Unlock()
	}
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(url.Values{"csrf": {csrf}}.Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c)
	err := http.ErrAbortHandler
	s.requireSession(func(_ http.ResponseWriter, r *http.Request) { cancel(); err = r.Context().Err() }).ServeHTTP(httptest.NewRecorder(), r)
	return err
}
