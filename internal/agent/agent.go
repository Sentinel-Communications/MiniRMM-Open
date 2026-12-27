// Package agent is the agent's main loop: renew if due, resend unconfirmed
// results, check in, run jobs, sleep.
package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/console"
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/agent/health"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode"
	"github.com/sentinel-communications/minirmm-open/internal/agent/relup"
	"github.com/sentinel-communications/minirmm-open/internal/agent/scan"
	"github.com/sentinel-communications/minirmm-open/internal/agent/wuctl"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// ServerMarkers are files that only a MiniRMM server installation has.
// Tests point them elsewhere.
var ServerMarkers = []string{"/etc/minirmm/server.yaml", "/usr/local/bin/minirmm-server"}

// ServerInstalled reports whether the MiniRMM server is installed on this
// machine.
func ServerInstalled() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	for _, p := range ServerMarkers {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// Agent ties the pieces together.
type Agent struct {
	cfg     *config.Config
	log     *slog.Logger
	client  *client.Client
	journal *journal.Journal
	runner  *jobs.Runner
	scanner *scan.Scanner
	console *console.Manager
	version string

	lastPrune    time.Time
	scanInterval time.Duration

	upd         Updater
	updating    bool   // this binary installed an update and waits to be restarted
	updateWatch bool   // an update-agent job waits on the update state
	confirmJob  string // this is the new binary: confirm after a check-in

	pve       *pvenode.Env // set on a Proxmox node
	pveSentAt time.Time

	reboot      func(context.Context) error // tests replace it
	installing  func() string               // which package manager is at work, "" = none (tests replace it)
	bootTime    func() time.Time            // when the system booted (tests replace it)
	rebootJobID string                      // a reboot this agent started
	rebootSince time.Time

	relupBusy   bool                                             // a release upgrade runs in its unit
	relupEnv    func(*relup.Checker)                             // tests: fake system
	relupStart  func(ctx context.Context, job, dir string) error // tests: instead of systemd-run
	relupActive func(job string) bool                            // tests: instead of systemctl is-active

	factsHook func(*api.Facts) // tests: adjust the facts sent

	scriptsAllHosts atomic.Bool   // the server's setting, from the last check-in
	smartRun        health.Runner // nil: no disk health (tests, Windows)
	smartLast       *api.SMARTReport
	protectionRun   health.ScriptRunner // nil: not on Windows
	protectionLast  *api.Protection
	protectionNew   chan *api.Protection // a finished reading
	protectionBusy  bool
	inventoryRetry  time.Time
	containersAt    time.Time // last look at the containers
}

// WithSMART replaces smartctl (tests).
func WithSMART(r health.Runner) Option { return func(a *Agent) { a.smartRun = r } }

// WithProtection replaces the script that asks Windows what protects the
// machine (tests).
func WithProtection(r health.ScriptRunner) Option { return func(a *Agent) { a.protectionRun = r } }

// WithTunnelRootCAs replaces the public CAs the tunnel is checked with (tests).
func WithTunnelRootCAs(p *x509.CertPool) Option {
	return func(a *Agent) { a.client.SetTunnelRootCAs(p) }
}

// WithFacts adjusts the facts the agent sends (tests).
func WithFacts(f func(*api.Facts)) Option { return func(a *Agent) { a.factsHook = f } }

// Option changes how an agent is built (tests).
type Option func(*Agent)

// WithPatcher replaces package manager detection.
func WithPatcher(detect func(context.Context) (patcher.Patcher, error)) Option {
	return func(a *Agent) { a.scanner = scan.New(a.cfg.StateDir, detect) }
}

// WithBootTime replaces the system's boot time.
func WithBootTime(t time.Time) Option {
	return func(a *Agent) { a.bootTime = func() time.Time { return t } }
}

// WithInstalling replaces the check for a package manager at work.
func WithInstalling(f func() string) Option { return func(a *Agent) { a.installing = f } }

// WithReboot replaces the system reboot.
func WithReboot(f func(context.Context) error) Option { return func(a *Agent) { a.reboot = f } }

// RunOnce does one round of the loop (tests).
func (a *Agent) RunOnce(ctx context.Context) error {
	_, err := a.step(ctx)
	return err
}

// New builds an agent from its config.
func New(cfg *config.Config, log *slog.Logger, version string, opts ...Option) (*Agent, error) {
	c, err := client.New(cfg, log)
	if err != nil {
		return nil, err
	}
	if c.Identity() == nil {
		return nil, client.ErrNotEnrolled
	}
	j, err := journal.Open(cfg.StateDir + "/jobs")
	if err != nil {
		return nil, err
	}
	container := facts.InContainer()
	sc := scan.New(cfg.StateDir, func(ctx context.Context) (patcher.Patcher, error) {
		env := patcher.SystemEnv(container)
		env.WorkDir = cfg.StateDir
		env.BootID = func() string { return journal.BootID() }
		env.BootTime = facts.BootTime
		env.Programs = cfg.ProgramUpdates == nil || *cfg.ProgramUpdates
		if runtime.GOOS == "windows" && cfg.WindowsUpdateControl {
			env.WUControl = func() (bool, string) {
				st := wuctl.Ensure(cfg.StateDir)
				return st.Controlled, st.Conflict
			}
		}
		return patcher.Detect(ctx, env)
	})
	a := &Agent{cfg: cfg, log: log, client: c, journal: j, scanner: sc, version: version,
		scanInterval: scan.DefaultInterval, reboot: systemReboot, installing: patcher.Installing, bootTime: facts.BootTime}
	if runtime.GOOS == "linux" {
		a.smartRun = health.System
	}
	if runtime.GOOS == "windows" {
		a.protectionRun = health.PowerShell(cfg.StateDir)
	}
	if facts.IsPVEHost() {
		env := pvenode.System()
		a.pve = &env
	}
	for _, o := range opts {
		o(a)
	}
	if ServerInstalled() {
		// Root here is root over MiniRMM itself: its CA and secret keys,
		// every admin account and the audit log. Whatever agent.yaml or
		// the server says, no console or script reaches this machine
		// through the dashboard.
		c := *a.cfg
		off := false
		c.RemoteConsole.Enabled, c.Scripts.Enabled = &off, &off
		a.cfg = &c
		log.Info("the MiniRMM server is installed here: remote consoles and saved scripts are refused on this machine")
	}
	a.scanner.SetBoot(a.bootTime)
	a.console = console.New(a.cfg.RemoteConsole, c, log)
	r := jobs.NewRunner(j, log, cfg.PVEHostJobs, a.isPVE, version)
	a.runner = r
	a.registerPVE(r)
	a.updateDefaults()
	a.updateWatch = true // look for an update left by the previous binary
	// Timeouts from the plan's job-timeout table, and patchLimit.
	r.Register(jobs.TypeScan, 15*time.Minute, a.scanJob)
	r.Register(jobs.TypePatch, patchLimit, a.patchJob)
	r.Register(jobs.TypeReboot, 15*time.Minute, a.rebootJob)
	r.Register(jobs.TypeUpdateAgent, time.Hour, a.updateJob) // a slow line; a download that stands still ends sooner
	r.Register(jobs.TypeScript, api.MaxScriptTimeout+time.Minute, a.scriptJob)
	r.Register(jobs.TypeContainers, 60*time.Minute, a.containersJob)
	r.Register(jobs.TypeInventory, 10*time.Minute, a.inventoryJob)
	a.registerRelup(r)
	a.setupWindows(r)
	r.OnProgress(func(job api.Job, tail string) {
		pctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := c.SendProgress(pctx, api.JobProgress{JobID: job.ID, Attempt: job.Attempt, Output: tail}); err != nil {
			log.Debug("progress not delivered", "job", job.ID, "err", err)
		}
	})
	return a, nil
}

// scanJob is the `scan` job: refresh, scan, report.
func (a *Agent) scanJob(ctx context.Context, job api.Job, _ *jobs.Output) (string, string) {
	rep, err := a.scanner.Run(ctx, job.ID)
	if err != nil {
		a.log.Error("saving scan report", "err", err)
	}
	a.flushScan(ctx)
	if rep.Error != "" {
		return api.JobFailed, scan.Summary(rep)
	}
	return api.JobDone, scan.Summary(rep)
}

// patchLimit is how long a patch job may take. Installing the updates of a
// slow machine, or Windows' cumulative ones, can take hours; one that is
// stuck is noticed sooner, by its silence (command.Quiet).
const patchLimit = 4 * time.Hour

// scheduledScan runs a scan when one is due.
func (a *Agent) scheduledScan(ctx context.Context) {
	if !a.scanner.Due(time.Now(), a.scanInterval, jitter) && !(a.scanner.Stale() && a.installing() == "") {
		return
	}
	if a.scanner.StaleSinceBoot() {
		a.log.Info("scanning packages: the last scan was taken before this boot")
	} else {
		a.log.Info("scanning packages")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	rep, err := a.scanner.Run(ctx, "")
	if err != nil {
		a.log.Error("saving scan report", "err", err)
	}
	if rep.Error != "" {
		a.log.Warn("package scan failed", "manager", rep.Manager, "err", rep.Error)
	} else {
		pend, sec := rep.Counts()
		a.log.Info("package scan done", "manager", rep.Manager, "pending", pend, "security", sec, "reboot_required", rep.RebootRequired)
	}
	a.flushScan(ctx)
}

// flushScan sends the saved report if the server has not confirmed it.
// Network errors leave it for the next round.
func (a *Agent) flushScan(ctx context.Context) {
	rep, err := a.scanner.Pending()
	if err != nil {
		return
	}
	err = a.client.SendScan(ctx, rep)
	var ae *client.APIError
	switch {
	case err == nil:
	case errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != http.StatusTooManyRequests && ae.Code == "":
		// The server refuses this report for good (malformed, too
		// large); resending will not help.
		a.log.Error("server refused the scan report; not resending", "err", err)
	default:
		a.log.Warn("scan report not delivered; will resend", "err", err)
		return
	}
	if err := a.scanner.MarkReported(rep.ScannedAt); err != nil {
		a.log.Error("saving scan state", "err", err)
	}
}

// Runner exposes the job runner so handlers can be registered.
func (a *Agent) Runner() *jobs.Runner { return a.runner }

// Run loops until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	id := a.client.Identity()
	tunnelURL := ""
	if ts := a.client.TunnelSettings(); ts != nil {
		tunnelURL = ts.URL
	}
	a.log.Info("agent starting", "version", a.version, "agent", id.AgentID, "server", a.cfg.Server,
		"transport", a.client.Mode(), "tunnel", tunnelURL,
		"cert_expires", id.Leaf().NotAfter.Format(time.DateOnly), "pve_host_jobs", a.cfg.PVEHostJobs,
		"self_update", a.upd.PublicKey != "")

	go a.console.Run(ctx)
	backoff := time.Duration(0)
	for {
		next, err := a.step(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			backoff = nextBackoff(backoff, err)
			a.logStepError(err, backoff)
			next = backoff
		} else {
			backoff = 0
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(jitter(next)):
		}
	}
}

// step does one round and returns when to run the next.
func (a *Agent) step(ctx context.Context) (time.Duration, error) {
	if a.client.NeedsRenewal() {
		if err := a.client.Renew(ctx); err != nil {
			a.log.Warn("certificate renewal failed; will retry", "err", err)
		} else {
			a.log.Info("certificate renewed", "expires", a.client.Identity().Leaf().NotAfter.Format(time.DateOnly))
		}
	}
	if a.updateWatch {
		a.updateWatch = a.resolveUpdate(ctx)
		if !a.updateWatch {
			a.updating = false // rolled back without a restart: carry on
		}
	}
	refused, err := a.flushResults(ctx)
	if err != nil {
		return 0, err
	}
	a.flushScan(ctx)
	f := facts.Collect(a.version)
	f.ConsoleMode = a.cfg.RemoteConsole.Mode()
	f.ScriptsMode = a.cfg.Scripts.Mode()
	f.SMART = a.smart(ctx, &f)
	f.Protection = a.protection(ctx)
	if f.ConsoleMode != api.ConsoleOff {
		f.Console = a.cfg.RemoteConsole.Account()
	}
	if a.factsHook != nil {
		a.factsHook(&f)
	}
	if a.pve != nil {
		f.Role = api.RolePVENode
	}
	pf := a.pveFacts(ctx)
	resp, err := a.client.CheckinPVE(ctx, f, pf)
	if err != nil {
		if pf != nil {
			a.pveSentAt = time.Time{} // send them next time
		}
		return 0, err
	}
	// Over the tunnel the agent can't check that the answer comes from its
	// server (Cloudflare ends the TLS connection), so the server's "all
	// hosts" settings count only over the LAN: consoles and scripts through
	// the tunnel need this host's own config.
	lan := a.client.LastPath() == api.TransportLAN
	a.console.SetAllHosts(resp.ConsoleAllHosts && lan)
	a.scriptsAllHosts.Store(resp.ScriptsAllHosts && lan)
	if a.confirmJob != "" {
		a.confirmUpdate(ctx)
	}
	a.dropRefused(ctx, refused)
	a.relupBusy = a.followRelups(ctx)
	for _, job := range resp.Jobs {
		if ctx.Err() != nil || a.rebootPending(ctx) || a.updating || a.relupBusy {
			break // jobs stay queued on the server until after the reboot, update or release upgrade
		}
		if job.Type == jobs.TypeUpdateAgent && a.console.Open() > 0 {
			continue // it would cut off an admin at work; it stays queued
		}
		if res := a.runner.Run(ctx, job); res != nil {
			a.send(ctx, *res)
		}
	}
	if resp.ScanIntervalSec > 0 {
		a.scanInterval = clamp(time.Duration(resp.ScanIntervalSec)*time.Second, 15*time.Minute, 7*24*time.Hour)
	}
	if ctx.Err() == nil && !a.rebootPending(ctx) && !a.updating && !a.relupBusy {
		a.scheduledScan(ctx)
		a.scheduledInventory(ctx)
	}
	if time.Since(a.lastPrune) > 24*time.Hour {
		if err := a.journal.Prune(30 * 24 * time.Hour); err != nil {
			a.log.Warn("journal prune failed", "err", err)
		}
		a.lastPrune = time.Now()
	}
	next := time.Duration(resp.NextCheckinSec) * time.Second
	if next <= 0 {
		next = a.cfg.CheckinInterval
	}
	if a.relupBusy {
		next = min(next, 15*time.Second) // live output while the upgrade runs
	}
	return clamp(next, 5*time.Second, time.Hour), nil
}

// flushResults resends results the server has not confirmed. It stops at
// the first network error so a down server is not hammered. It returns the
// results the server said no to: they must not keep the agent from
// checking in.
func (a *Agent) flushResults(ctx context.Context) (refused []api.JobResult, err error) {
	pending, err := a.journal.Unacked()
	if err != nil {
		return nil, err
	}
	for _, e := range pending {
		err := a.sendErr(ctx, *e.Result)
		if saysNo(err) {
			a.log.Warn("the server refuses this job's result", "job", e.Result.JobID, "err", err)
			refused = append(refused, *e.Result)
			continue
		}
		if err != nil {
			return refused, err
		}
	}
	return refused, nil
}

// saysNo reports whether an answer refuses what was sent: too large, not
// readable, or not to the liking of a filter on the way. Errors with one of
// our codes are about the agent, and 408 and 429 pass.
func saysNo(err error) bool {
	var ae *client.APIError
	return errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Code == "" &&
		ae.Status != http.StatusTooManyRequests && ae.Status != http.StatusRequestTimeout
}

// dropRefused settles results the server refused although it answers
// check-ins: sending the same again would never succeed. It gets them
// without their output, which is what it can have taken offence at. If it
// refuses that too, they are given up; the server's own time limit then
// closes the job.
func (a *Agent) dropRefused(ctx context.Context, results []api.JobResult) {
	for _, r := range results {
		r.Output = fmt.Sprintf("[the server refused this job's result with its output (%d bytes); the output is in the agent's journal on the host]", len(r.Output))
		err := a.sendErr(ctx, r)
		if err == nil {
			continue
		}
		if !saysNo(err) {
			a.log.Warn("result not delivered; will resend", "job", r.JobID, "err", err)
			continue
		}
		a.log.Error("the server refuses this job's result even without its output; not resending", "job", r.JobID, "err", err)
		if err := a.journal.Ack(r.JobID); err != nil {
			a.log.Error("journal ack failed", "job", r.JobID, "err", err)
		}
	}
}

func (a *Agent) send(ctx context.Context, r api.JobResult) {
	if err := a.sendErr(ctx, r); err != nil {
		a.log.Warn("result not delivered; will resend", "job", r.JobID, "err", err)
	}
}

func (a *Agent) sendErr(ctx context.Context, r api.JobResult) error {
	err := a.client.SendResult(ctx, r)
	// 410: the server has no such job any more (cancelled, pruned, another
	// attempt). Resending would never succeed, so treat it as delivered.
	if err == nil || client.IsStatus(err, http.StatusGone) {
		if aerr := a.journal.Ack(r.JobID); aerr != nil {
			a.log.Error("journal ack failed", "job", r.JobID, "err", aerr)
		}
		return nil
	}
	return err
}

func (a *Agent) logStepError(err error, retry time.Duration) {
	id := a.client.Identity()
	switch {
	case client.IsCode(err, api.CodeRevoked):
		a.log.Error("this agent has been revoked on the server; it needs a new enrollment token: minirmm-agent enroll --token <token>", "retry_in", retry)
	case client.IsCode(err, api.CodeReenroll), client.IsCode(err, api.CodeBadToken):
		a.log.Error("the server no longer accepts this agent's identity; re-enroll: minirmm-agent enroll --token <token>", "err", err, "retry_in", retry)
	case client.IsCode(err, api.CodeServerTooOld):
		a.log.Error("this agent is newer than the MiniRMM server; upgrade the server first (the server always goes first)", "err", err, "retry_in", retry)
	case id != nil && time.Now().After(id.Leaf().NotAfter):
		a.log.Error("this agent's certificate expired; re-enroll with a new token: minirmm-agent enroll --token <token>",
			"expired", id.Leaf().NotAfter.Format(time.DateOnly), "retry_in", retry)
	default:
		a.log.Warn("check-in failed", "err", err, "retry_in", retry)
	}
}

// nextBackoff doubles from 10s up to 5 minutes; identity problems that need
// a human wait an hour between attempts.
func nextBackoff(prev time.Duration, err error) time.Duration {
	if client.IsCode(err, api.CodeRevoked) || client.IsCode(err, api.CodeReenroll) || client.IsCode(err, api.CodeBadToken) {
		return time.Hour
	}
	var ae *client.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests {
		return 5 * time.Minute
	}
	if prev < 10*time.Second {
		return 10 * time.Second
	}
	return min(prev*2, 5*time.Minute)
}

// jitter spreads check-ins by ±10% so agents do not move in lockstep.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	f := 0.9 + rand.Float64()*0.2
	return time.Duration(float64(d) * f)
}

func clamp(d, lo, hi time.Duration) time.Duration {
	return max(lo, min(d, hi))
}
