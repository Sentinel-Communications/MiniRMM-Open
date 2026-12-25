// Command minirmm-agent is the MiniRMM agent.
//
//	minirmm-agent enroll --server HOST:PORT --ca-fp SHA256 --token TOKEN
//	minirmm-agent run
//	minirmm-agent status
//	minirmm-agent facts
//	minirmm-agent version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/agent/inventory"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/relup"
	"github.com/sentinel-communications/minirmm-open/internal/agent/scan"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "enroll":
		err = cmdEnroll(args)
	case "run":
		err = cmdRun(args)
	case "status":
		err = cmdStatus(args)
	case "scan":
		err = cmdScan(args)
	case "patch":
		err = cmdPatch(args)
	case "update-guard":
		err = cmdUpdateGuard(args)
	case "release-upgrade-exec":
		err = cmdRelupExec(args)
	case "console":
		err = cmdConsole(args)
	case "scripts":
		err = cmdScripts(args)
	case "inventory":
		b, _ := json.MarshalIndent(inventory.Collect(context.Background()), "", "  ")
		fmt.Println(string(b))
	case "service":
		err = cmdService(args)
	case "facts":
		b, _ := json.MarshalIndent(facts.Collect(version), "", "  ")
		fmt.Println(string(b))
	case "version", "-version", "--version":
		fmt.Println("minirmm-agent", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: minirmm-agent <command> [flags]

commands:
  enroll   --server HOST:PORT --ca-fp SHA256 --token TOKEN [--config path] [--force]
           [--transport lan|tunnel|auto]
           [--tunnel-url URL --tunnel-client-id ID]   (secret: MINIRMM_TUNNEL_CLIENT_SECRET)
           enroll with the server and write the config; re-running on an
           enrolled agent re-enrolls it under the same ID (needs --force).
           The tunnel flags are only for agents that cannot reach the LAN
           server at enrollment; otherwise the server sends tunnel settings.
  run      [--config path]   run the agent (systemd, OpenRC or the
                             Windows service runs this)
  status   [--config path]   show identity, certificate and pending results
  facts                      print the facts this agent would report
  scan     [--json]          scan packages now and print the result (does
                             not send it; the running agent scans on its own)
  patch    [--scope security|all] [--apply]
                             scan, then simulate the upgrade and check it
                             against the patch limits; installs only with
                             --apply. Nothing is sent to the server.
  scripts  on | off | auto | status
                             allow or refuse the dashboard's saved scripts
                             on this host; auto leaves it to the server
                             (the default). They run as root on Linux, as
                             SYSTEM on Windows.
  inventory                  print the hardware and software this agent
                             would report
  console  on | off | auto | status [--user NAME]
                             allow or refuse remote consoles on this host;
                             auto leaves it to the server (the default).
                             They run as root (or NAME) on Linux, as SYSTEM
                             on Windows. Restart the agent afterwards.
  version
`+serviceUsage)
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file to write")
	server := fs.String("server", "", "server agent listener, host:port")
	caFP := fs.String("ca-fp", "", "SHA-256 fingerprint of the server's root CA")
	token := fs.String("token", "", "enrollment token (or set MINIRMM_ENROLL_TOKEN)")
	stateDir := fs.String("state-dir", "", "state directory (default "+osutil.StateDir+")")
	force := fs.Bool("force", false, "re-enroll an agent that is already enrolled")
	transport := fs.String("transport", "", "lan, tunnel or auto (default auto)")
	tunnelURL := fs.String("tunnel-url", "", "Cloudflare hostname, e.g. https://rmm.example.com")
	tunnelID := fs.String("tunnel-client-id", "", "Cloudflare Access service token client ID")
	_ = fs.Parse(args)
	if *token == "" {
		*token = os.Getenv("MINIRMM_ENROLL_TOKEN")
	}
	if runtime.GOOS == "windows" && !osutil.IsAdmin() {
		return errors.New("run this from an elevated PowerShell or command prompt (Run as administrator)")
	}

	// Start from the existing config if there is one, so local settings
	// (pve_host_jobs, intervals) survive re-enrollment.
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		d := config.Defaults()
		cfg = &d
	}
	if *server != "" {
		cfg.Server = *server
	}
	if *caFP != "" {
		cfg.CAFingerprint = *caFP
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	if *transport != "" {
		cfg.Transport = *transport
	}
	if *tunnelURL != "" {
		// The secret comes from the environment so it stays out of the
		// process list and shell history.
		cfg.TunnelURL, cfg.TunnelClientID = *tunnelURL, *tunnelID
		cfg.TunnelClientSecret = os.Getenv("MINIRMM_TUNNEL_CLIENT_SECRET")
	}
	if (cfg.Server == "" && cfg.TunnelURL == "") || cfg.CAFingerprint == "" || *token == "" {
		return errors.New("enroll needs --server (or --tunnel-url), --ca-fp and --token")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	// A host enrolled with a server that has another CA (reinstalled, or
	// a move) sets the old server's files aside first (--force only).
	oldCA, err := client.PrepareEnroll(cfg.StateDir, cfg.CAFingerprint, *force)
	if err != nil {
		return err
	}
	if oldCA != "" {
		fmt.Printf("previous server (CA %.16s…) replaced; its identity is kept as *.replaced in %s\n", oldCA, cfg.StateDir)
	}

	log := newLogger(cfg.LogLevel)
	c, err := client.New(cfg, log)
	if err != nil {
		return err
	}
	if id := c.Identity(); id != nil && !*force {
		return fmt.Errorf("already enrolled as %s; use --force to re-enroll (the agent keeps its ID unless it was revoked)", id.AgentID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := c.Enroll(ctx, strings.TrimSpace(*token), facts.Collect(version))
	if err != nil {
		return fmt.Errorf("enrollment failed: %w", err)
	}
	if err := cfg.Write(*cfgPath); err != nil {
		return err
	}
	leaf := c.Identity().Leaf()
	fmt.Printf("enrolled as %s\ncertificate expires %s\nconfig written to %s\n", resp.AgentID, leaf.NotAfter.Format(time.DateOnly), *cfgPath)
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	_ = fs.Parse(args)
	if handled, err := runAsService(*cfgPath); handled {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	a, err := agent.New(cfg, log, version)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go tidyLog(ctx, log)
	err = a.Run(ctx)
	log.Info("agent stopped")
	return err
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	_ = fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	c, err := client.New(cfg, newLogger("error"))
	if err != nil {
		return err
	}
	id := c.Identity()
	if id == nil {
		return client.ErrNotEnrolled
	}
	leaf := id.Leaf()
	fmt.Printf("agent ID:        %s\nserver:          %s\nCA fingerprint:  %s\n", id.AgentID, cfg.Server, cfg.CAFingerprint)
	fmt.Printf("certificate:     expires %s (renews after %s)\n", leaf.NotAfter.Format(time.DateTime),
		leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore)*2/3).Format(time.DateTime))
	fmt.Printf("pve_host_jobs:   %v (PVE node detected: %v)\n", cfg.PVEHostJobs, facts.IsPVEHost())
	mode := c.Mode()
	if mode != cfg.Transport {
		mode += " (set by the server; config says " + cfg.Transport + ")"
	}
	fmt.Printf("transport:       %s\n", mode)
	if ts := c.TunnelSettings(); ts != nil {
		src := "agent config"
		if ts.Version > 0 {
			src = fmt.Sprintf("from server, version %d", ts.Version)
		}
		fmt.Printf("tunnel:          %s, client ID %s (%s)\n", ts.URL, ts.ClientID, src)
	} else {
		fmt.Printf("tunnel:          not configured\n")
	}
	j, err := journal.Peek(cfg.StateDir + "/jobs")
	if err == nil {
		un, _ := j.Unacked()
		fmt.Printf("unsent results:  %d\n", len(un))
	}
	return nil
}

func cmdPatch(args []string) error {
	fs := flag.NewFlagSet("patch", flag.ExitOnError)
	scope := fs.String("scope", patcher.ScopeSecurity, "security or all")
	apply := fs.Bool("apply", false, "install the updates (default: dry run)")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Minute)
	defer cancel()
	p, err := patcher.Detect(ctx, patcher.SystemEnv(facts.InContainer()))
	if err != nil {
		return err
	}
	fmt.Println("Scanning...")
	r := patcher.Scan(ctx, p)
	fmt.Println(scan.Summary(r))
	if r.Error != "" {
		os.Exit(1)
	}
	o, err := patcher.Patch(ctx, p, r, patcher.PatchRequest{Scope: *scope, DryRun: !*apply}, os.Stdout)
	if err != nil {
		return err
	}
	if *apply {
		fmt.Println(patcher.SummaryLine(o))
	}
	return nil
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the full report as JSON")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	p, err := patcher.Detect(ctx, patcher.SystemEnv(facts.InContainer()))
	if err != nil {
		return err
	}
	r := patcher.Scan(ctx, p)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	for _, pk := range r.Packages {
		flag := " "
		if pk.Security {
			flag = "S"
		}
		fmt.Printf("%s %-8s %-40s %s -> %s\n", flag, pk.Action, pk.Name, pk.Current, pk.Available)
	}
	fmt.Println(scan.Summary(r))
	if r.Error != "" {
		os.Exit(1)
	}
	return nil
}

// cmdUpdateGuard is started by the old binary during an agent update, from
// <exe>.prev, outside the agent's service: it restarts the service into the
// new binary and restores the old one unless the new one checks in.
func cmdUpdateGuard(args []string) error {
	fs := flag.NewFlagSet("update-guard", flag.ExitOnError)
	dir := fs.String("state", osutil.StateDir, "agent state directory")
	_ = fs.Parse(args)
	var w io.Writer = os.Stderr
	if runtime.GOOS == "windows" {
		// A detached process has no console: the guard keeps its own log
		// next to update.json.
		if lf, err := openLogFile(filepath.Join(*dir, "update-guard.log"), 1<<20); err == nil {
			defer lf.Close()
			w = lf
		}
	}
	log := slog.New(slog.NewTextHandler(w, nil))
	ctx, cancel := context.WithTimeout(context.Background(), selfupdate.RollbackAfter+5*time.Minute)
	defer cancel()
	return selfupdate.Guard(ctx, *dir, log, selfupdate.RestartService, 2*time.Second)
}

// cmdRelupExec runs inside the transient unit the release-upgrade job
// starts (minirmm-relup-<job>); not for use by hand.
func cmdRelupExec(args []string) error {
	if len(args) != 1 || !strings.HasPrefix(args[0], "/") {
		return errors.New("usage: minirmm-agent release-upgrade-exec <state dir> (started by the agent)")
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root")
	}
	r := &relup.Runner{Dir: args[0], Root: "/", Cmd: relup.ExecCmd, BootID: journal.BootID,
		Reboot: func(ctx context.Context) error {
			o, err := command.New(ctx, "systemctl", "reboot").CombinedOutput()
			if err = command.OK(err); err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(o)))
			}
			return nil
		}}
	return r.Run(context.Background())
}
