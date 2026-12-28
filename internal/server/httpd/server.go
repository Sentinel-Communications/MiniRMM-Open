// Package httpd runs MiniRMM's listeners: the admin listener (dashboard and
// admin API), the agent listener (mutual TLS, /api/agent/* only) and the
// optional tunnel listener (plain HTTP on loopback for cloudflared,
// /api/agent/* only).
//
// The directory would be internal/server/http in the plan's layout; it is
// named httpd so the package name does not shadow net/http.
package httpd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/config"
	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
	"github.com/sentinel-communications/minirmm-open/internal/server/registry"
	"github.com/sentinel-communications/minirmm-open/internal/server/secrets"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/tunnel"
	"github.com/sentinel-communications/minirmm-open/internal/server/web"
)

// Version is set by the server's main package.
var Version = "dev"

// SourceURL is where the source code of this program can be found. The
// AGPL asks anyone who runs a changed version for others to offer them its
// source, so a fork sets this to its own repository at build time:
// make SOURCE_URL=https://example.org/my-fork
var SourceURL = "https://github.com/Sentinel-Communications/MiniRMM-Open"

// sourceLink is the footer's link to the source of the running version: its
// release tag for a release version, the repository itself otherwise.
func sourceLink() string {
	base := strings.TrimRight(SourceURL, "/")
	if !strings.HasPrefix(base, "https://") {
		return ""
	}
	if releaseVersion.MatchString(Version) && strings.Contains(base, "github.com/") {
		return base + "/tree/v" + Version
	}
	return base
}

var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// Server holds everything the handlers need.
type Server struct {
	cfg *config.Config
	st  *store.Store
	ca  *pki.CA
	log *slog.Logger
	ui  *web.UI
	box *secrets.Box
	// For mayOpen: the dashboard's routes, and the right each takes.
	routesOnce sync.Once
	routeMux   *http.ServeMux
	routeRight map[string]right
	// access checks Cloudflare Access tokens on the tunnel listener; nil
	// when the check is turned off.
	access *tunnel.Verifier

	engineMu sync.Mutex // one scheduler/batcher pass at a time; before runMu
	runMu    sync.Mutex // guards the runs' progress; never held while Proxmox is asked (offLock)

	alertMu   sync.Mutex    // one alert worker pass at a time; guards backupLooked
	raiseMu   sync.Mutex    // one raise at a time (grouping reads, then writes)
	alertKick chan struct{} // wakes the alert worker
	paceMu    sync.Mutex
	paces     map[[2]string]*pace // by channel and kind of alert (alertsend.go)
	smtpTLS   *tls.Config         // tests: trust a fake SMTP server
	// webhookClient sends webhooks (tests: trust a fake receiver); nil:
	// a default client.
	webhookClient *http.Client
	notifyMu      sync.Mutex // alert settings edits

	pveMu  sync.Mutex // one Proxmox sync pass at a time
	sortMu sync.Mutex // node agents are sorted into clusters by one at a time
	// relupMu: one release-upgrade pass or start at a time; relupPrunedAt: the
	// last snapshot retention pass for them.
	relupMu       sync.Mutex
	relupPrunedAt time.Time
	ghClient      *http.Client   // GitHub release fetch (tests replace it)
	ghMu          sync.Mutex     // guards changes to the GitHub settings
	ghRun         sync.Mutex     // one check at a time
	macsMu        sync.Mutex     // guards macs (not pveMu: PVEOnce holds that)
	macs          []string       // the server's own MACs (finds its guest)
	pveRoots      *x509.CertPool // tests: trust a fake Proxmox server

	enrollLimit *rateLimiter // wrong enrollment tokens, by address
	strangers   *rateLimiter // audit entries nobody logged in for, by action
	checkins    *rateLimiter // what one agent may ask of the server, by agent
	reports     *rateLimiter
	signals     *rateLimiter
	renewals    *rateLimiter
	hostAlerts  *rateLimiter // new health alerts, by host
	loginLimit  *rateLimiter
	setupLimit  *rateLimiter
	// TOTP failures: per user per minute and per hour (a password holder
	// guessing 6-digit codes gets about 480 tries a day, ~0.15% odds), and
	// per IP per minute.
	loginUser   *rateLimiter // wrong passwords, by user name
	mfaUserMin  *rateLimiter
	mfaUserHour *rateLimiter
	mfaIP       *rateLimiter
	codeMin     *rateLimiter // wrong codes inside a session, by session
	codeHour    *rateLimiter
	started     time.Time

	imageMu    sync.Mutex // one pass over the registries at a time
	imageKick  chan struct{}
	imageLimit *rateLimiter // lookups, by host
	registry   *registry.Client

	vulnMu   sync.Mutex // one vulnerability check at a time
	vulnKick chan struct{}
	vulnBusy atomic.Bool
	vulnURL  func(string) string // tests: where the lists come from
	vulnHTTP *http.Client        // tests

	backupLooked time.Time                        // backupwatch.go
	waiting      atomic.Pointer[map[string]*held] // outage.go: hosts whose "offline" alert waits
	layout       atomic.Pointer[layout]           // the last one, kept for a few seconds

	devLocks deviceLocks
	devProbe deviceProbe
	devSoon  soonList

	consoles *consoleHub

	asTenant int64 // tests: limit every admin to this tenant
}

// New builds a server. The CA must already have a server certificate.
func New(cfg *config.Config, st *store.Store, ca *pki.CA, box *secrets.Box, log *slog.Logger) (*Server, error) {
	ui, err := web.New()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:         cfg,
		st:          st,
		ca:          ca,
		log:         log,
		ui:          ui,
		box:         box,
		enrollLimit: newRateLimiter(30, time.Minute),
		strangers:   newRateLimiter(60, time.Minute),
		checkins:    newRateLimiter(checkinsPerMin, time.Minute),
		reports:     newRateLimiter(reportsPerMin, time.Minute),
		signals:     newRateLimiter(reportsPerMin, time.Minute),
		renewals:    newRateLimiter(renewalsPerHour, time.Hour),
		hostAlerts:  newRateLimiter(alertsPerHost, time.Hour),
		loginLimit:  newRateLimiter(5, time.Minute),
		setupLimit:  newRateLimiter(10, time.Minute),
		loginUser:   newRateLimiter(30, time.Hour),
		mfaUserMin:  newRateLimiter(5, time.Minute),
		mfaUserHour: newRateLimiter(20, time.Hour),
		mfaIP:       newRateLimiter(10, time.Minute),
		codeMin:     newRateLimiter(5, time.Minute),
		codeHour:    newRateLimiter(20, time.Hour),
		started:     time.Now(),
		alertKick:   make(chan struct{}, 1),
		paces:       map[[2]string]*pace{},
		vulnKick:    make(chan struct{}, 1),
		imageKick:   make(chan struct{}, 1),
		imageLimit:  newRateLimiter(imagesPerDay, 24*time.Hour),
		registry:    &registry.Client{},
		devProbe:    deviceProbe{monitor.Ping, monitor.Collect, monitor.CheckWeb},
		consoles:    newConsoleHub(),
	}
	if cfg.TunnelListen != "" && cfg.RequireAccessJWT() {
		s.access = tunnel.NewVerifier(cfg.TunnelAccessTeamDomain, cfg.TunnelAccessAUD)
	}
	return s, nil
}

// SetPVERoots sets the roots for the Proxmox API (tests).
func (s *Server) SetPVERoots(p *x509.CertPool) { s.pveRoots = p }

// SetSMTPTLS sets the TLS config for SMTP (tests).
func (s *Server) SetSMTPTLS(c *tls.Config) { s.smtpTLS = c }

// SetAccessVerifier replaces the Cloudflare Access verifier (tests).
func (s *Server) SetAccessVerifier(v *tunnel.Verifier) { s.access = v }

// AgentTLSConfig is the agent listener's TLS config: a client certificate is
// requested and verified against the root when present. It is optional at
// the TLS layer only because enrollment happens before the agent has one;
// every other agent endpoint requires it (see requireAgent).
func (s *Server) AgentTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: s.ca.GetCertificate,
		ClientAuth:     tls.VerifyClientCertIfGiven,
		ClientCAs:      s.ca.ClientCAs(),
	}
}

// AdminTLSConfig is the dashboard's TLS config.
func (s *Server) AdminTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: s.ca.GetCertificate,
		// TLS 1.2: forward-secret AEAD suites only (Go's default list still
		// has CBC-SHA1 ones). TLS 1.3 suites are not configurable and fine.
		CipherSuites: adminTLS12Suites,
	}
}

var adminTLS12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// setTimeouts limits how long one request may take. Transfers of whole
// binaries get more (transfer.go).
func setTimeouts(hs *http.Server) {
	hs.ReadHeaderTimeout = 10 * time.Second
	hs.ReadTimeout = 60 * time.Second
	hs.WriteTimeout = 60 * time.Second
	hs.IdleTimeout = 120 * time.Second
}

// answerWithin is how long a page may take for something that others have
// to answer first: less than the write limit, so that the admin gets to see
// how it went.
const answerWithin = 45 * time.Second

// lockWithin waits up to d for a lock that is held while others are asked.
func lockWithin(mu *sync.Mutex, d time.Duration) bool {
	for end := time.Now().Add(d); !mu.TryLock(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

// Run serves both listeners until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ctx = store.AsServer(ctx)
	servers := []*http.Server{
		{Addr: s.cfg.AdminListen, Handler: s.AdminHandler(), TLSConfig: s.AdminTLSConfig()},
		{Addr: s.cfg.AgentListen, Handler: s.AgentHandler(), TLSConfig: s.AgentTLSConfig()},
	}
	if s.cfg.TunnelListen != "" {
		// Plain HTTP: cloudflared on this machine terminates TLS.
		servers = append(servers, &http.Server{Addr: s.cfg.TunnelListen, Handler: s.TunnelHandler()})
		if s.access == nil {
			s.log.Warn("tunnel listener does not check Cloudflare Access tokens (tunnel_require_access_jwt: false); anything that can reach it needs only an agent token")
		}
	}
	// Sessions do not survive a restart: close what an abrupt stop left.
	if err := s.st.CloseStaleConsoles(ctx, "the server restarted"); err != nil {
		return err
	}
	if err := s.ConvertClusters(ctx, time.Now()); err != nil {
		return fmt.Errorf("converting the Proxmox settings: %w", err)
	}
	errc := make(chan error, len(servers))
	for _, hs := range servers {
		setTimeouts(hs)
		hs.ErrorLog = slog.NewLogLogger(s.log.Handler(), slog.LevelDebug)
		ln, err := net.Listen("tcp", hs.Addr)
		if err != nil {
			return err
		}
		s.log.Info("listening", "addr", ln.Addr().String())
		go func(hs *http.Server, ln net.Listener) {
			var err error
			if hs.TLSConfig == nil {
				err = hs.Serve(ln)
			} else {
				err = hs.ServeTLS(ln, "", "")
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(hs, ln)
	}
	go s.watchdog(ctx)
	go s.flushWorker(ctx)
	go s.jobSweeper(ctx)
	go s.relupWorker(ctx)
	go s.runEngine(ctx)
	go s.alertWorker(ctx)
	go s.pveWorker(ctx)
	go s.githubWorker(ctx)
	go s.vulnWorker(ctx)
	go s.imageWorker(ctx)
	go s.deviceWorker(ctx)
	go s.cleanupWorker(ctx)

	select {
	case <-ctx.Done():
	case err := <-errc:
		return err
	}
	s.consoles.shutdown() // also releases the agents' waiting requests
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, hs := range servers {
		_ = hs.Shutdown(shutCtx)
	}
	return nil
}

// watchdog renews the server certificate, purges expired sessions and
// prunes old alerts.
// Offline status is computed from last_seen when read, so it needs no job.
func (s *Server) watchdog(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.safely("watchdog", func() { s.watchdogOnce(ctx) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// flushWorker writes the check-ins that wait in memory (store.Flush); the
// last ones are written when the store is closed.
func (s *Server) flushWorker(ctx context.Context) {
	t := time.NewTicker(store.FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.safely("writing check-ins", func() {
				if err := s.st.Flush(ctx, now); err != nil && ctx.Err() == nil {
					s.log.Error("writing check-ins", "err", err)
				} else if d := time.Since(now); d > time.Minute {
					s.log.Warn("writing the check-ins took long: the disk is the limit", "took", d.Round(time.Second))
				}
			})
		}
	}
}

func (s *Server) watchdogOnce(ctx context.Context) {
	if issued, err := s.ca.EnsureServerCert(s.cfg.CertDNSNames(), s.cfg.CertIPs()); err != nil {
		s.log.Error("server certificate renewal failed", "err", err)
	} else if issued {
		s.log.Info("server certificate renewed", "not_after", s.ca.ServerCert().NotAfter)
		_ = s.st.Audit(ctx, "system", "server-cert.renew", "", "", "")
	}
	if err := s.st.PurgeExpiredSessions(ctx); err != nil {
		s.log.Error("purge sessions", "err", err)
	}
	if _, err := s.st.PruneAlerts(ctx, time.Now().Add(-alertsKeptFor)); err != nil {
		s.log.Error("prune alerts", "err", err)
	}
	if err := s.st.PruneMaintenance(ctx, time.Now().Add(-maintenanceKept)); err != nil {
		s.log.Error("prune maintenance times", "err", err)
	}
	s.pruneConsoles(ctx, time.Now())
}

// safely runs one pass of a background loop. A panic (a bug, possibly
// set off by unusual agent data) is logged with its stack and the loop goes
// on, instead of taking the whole server down; every pass releases its
// locks with defer.
func (s *Server) safely(name string, f func()) {
	defer func() {
		if p := recover(); p != nil {
			s.log.Error("background pass failed", "loop", name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	f()
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
