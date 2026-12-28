// Command minirmm-server is the MiniRMM server.
//
//	minirmm-server [serve]                     run the server
//	minirmm-server fingerprint                 print the CA fingerprint and server key pin
//	minirmm-server enroll-token [flags]        create an enrollment token
//	minirmm-server admin add-user NAME         create an admin account (prints a random password)
//	minirmm-server admin reset NAME            reset an admin's password (prints a new one)
//	minirmm-server agent list                  list agents
//	minirmm-server agent revoke ID             revoke an agent
//	minirmm-server version
//
// Every command takes -config (default /etc/minirmm/server.yaml). Run them as
// the minirmm user (sudo -u minirmm ...), so files they create stay readable
// by the service.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"github.com/sentinel-communications/minirmm-open/internal/server/releases"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	_ "time/tzdata" // policy time zones work without /usr/share/zoneinfo

	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/config"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
	"github.com/sentinel-communications/minirmm-open/internal/server/secrets"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "dev"

func main() {
	httpd.Version = version
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "fingerprint":
		err = cmdFingerprint(args)
	case "enroll-token":
		err = cmdEnrollToken(args)
	case "admin":
		err = cmdAdmin(args)
	case "agent":
		err = cmdAgent(args)
	case "release":
		err = cmdRelease(args)
	case "backup":
		err = cmdBackup(args)
	case "version", "-version", "--version":
		fmt.Println("minirmm-server", version)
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
	fmt.Fprint(os.Stderr, `usage: minirmm-server [command] [-config path]

commands:
  serve                       run the server (default)
  fingerprint                 print the CA fingerprint and server key pin
  enroll-token [-label L] [-uses N] [-ttl 24h]
                              create an enrollment token (-uses 0: unlimited until expiry)
  admin setup-link            print a one-time link to create the first admin (no admins yet)
  admin add-user NAME         create a server admin; prints a random password
                              (TOTP is set up at first login)
  admin reset NAME            new password, TOTP and recovery codes removed,
                              sessions ended; prints the new password. The
                              account keeps its role
  admin list                  list the accounts and their roles
  agent list                  list agents
  release import DIR          import the signed agents in DIR (make dist RELEASE_KEY=...)
  release list                list imported agent releases
  agent revoke ID             revoke an agent
  backup                      write an encrypted backup (database, pki/, secret.key)
                              to backup_dir, encrypted to backup_recipient (age)
  backup keygen               print a new age key pair for backups (run it off the server)
  backup decrypt -identity KEYFILE [-o OUT.tar.gz] FILE
                              decrypt a backup (also works with the age tool)
  version
`)
}

// env is what every command needs.
type env struct {
	cfg   *config.Config
	st    *store.Store // for the commands
	pages *store.Store // for the server: every call has to say for whom it is
	ca    *pki.CA
	box   *secrets.Box
	log   *slog.Logger
}

func (e *env) close() {
	if e.st != nil {
		e.st.Close()
	}
}

// open loads the config, checks file ownership, opens the database and the
// CA (creating both on first start when create is true).
func open(configPath string, create bool) (*env, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	log := newLogger(cfg.LogLevel)
	if err := checkRunAs(cfg.DataDir); err != nil {
		return nil, err
	}
	if create {
		if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
			return nil, err
		}
		if err := ensureSecretKey(filepath.Join(cfg.DataDir, "secret.key"), log); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "dl"), 0o755); err != nil {
			return nil, err
		}
	} else if _, err := os.Stat(filepath.Join(cfg.DataDir, "minirmm.db")); err != nil {
		return nil, fmt.Errorf("no database in %s; start the server once first", cfg.DataDir)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "minirmm.db"))
	if err != nil {
		return nil, err
	}
	box, err := secrets.Load(filepath.Join(cfg.DataDir, "secret.key"))
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("secret key: %w", err)
	}
	e := &env{cfg: cfg, st: st.ForServer(), pages: st, box: box, log: log}
	ca, created, err := pki.LoadOrCreate(filepath.Join(cfg.DataDir, "pki"), pki.Options{
		PermittedDNS:  cfg.CAPermittedDNS,
		PermittedNets: cfg.PermittedNets(),
	})
	if err != nil {
		e.close()
		return nil, err
	}
	e.ca = ca
	if created {
		log.Info("created internal CA", "permitted_dns", cfg.CAPermittedDNS, "permitted_nets", cfg.CAPermittedNets)
		_ = st.Audit(context.Background(), "system", "ca.create", "", "fp="+ca.RootFingerprint(), "")
	}
	return e, nil
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// checkRunAs refuses to run as root against a data directory owned by
// another user: files root creates there (SQLite WAL files, keys) would be
// unreadable by the service afterwards.
func checkRunAs(dataDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		return nil // does not exist yet; serve will create it
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return fmt.Errorf("%s belongs to uid %d; run this as that user, e.g. sudo -u minirmm minirmm-server ...", dataDir, st.Uid)
	}
	return nil
}

// ensureSecretKey creates the 256-bit key that encrypts secrets in the
// database (used from milestone 2 on). It lives in the data directory, not
// /etc, so the service can write it under ProtectSystem=strict.
func ensureSecretKey(path string, log *slog.Logger) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(k); err != nil {
		f.Close()
		return err
	}
	log.Info("created secret key", "path", path)
	return f.Close()
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	_ = fs.Parse(args)

	e, err := open(*cfgPath, true)
	if err != nil {
		return err
	}
	defer e.close()
	if _, err := e.ca.EnsureServerCert(e.cfg.CertDNSNames(), e.cfg.CertIPs()); err != nil {
		return err
	}
	pin, _ := e.ca.ServerKeyPin()
	e.log.Info("MiniRMM server starting",
		"version", version,
		"ca_fingerprint", pki.FormatFingerprint(e.ca.RootFingerprint()),
		"server_key_pin", pin,
		"server_cert_expires", e.ca.ServerCert().NotAfter.Format(time.DateOnly),
		"agent_server", e.cfg.AgentServer)
	srv, err := httpd.New(e.cfg, e.pages, e.ca, e.box, e.log)
	if err != nil {
		return err
	}
	if n, _ := e.st.CountUsers(context.Background()); n == 0 {
		// The plan's one-time admin setup link: printed to the journal on
		// every start until the first admin exists (each start replaces the
		// previous link).
		link, err := firstAdminLink(e, srv)
		if err != nil {
			return err
		}
		e.log.Warn("no admin account yet: open this one-time link within 24 hours to create one", "url", link)
	}
	if e.cfg.TunnelListen != "" {
		e.log.Info("tunnel listener enabled", "addr", e.cfg.TunnelListen, "access_check", e.cfg.RequireAccessJWT(), "team", e.cfg.TunnelAccessTeamDomain)
	}
	if err != nil {
		return err
	}
	// With many agents most of the memory is idle connections. Collecting
	// garbage twice as often as usual keeps the whole a quarter smaller, for
	// next to no CPU time. GOGC in the environment still decides.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = srv.Run(ctx)
	e.log.Info("MiniRMM server stopped")
	return err
}

// parse reads a command's options, before or after its arguments, and returns
// the arguments. Too many are an error: package flag stops at the first one,
// so a -config behind it would be ignored and the command would work on the
// installed server's database.
func parse(fs *flag.FlagSet, args []string, names ...string) ([]string, error) {
	var got []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		got, args = append(got, fs.Arg(0)), fs.Args()[1:]
	}
	switch {
	case len(got) < len(names):
		return nil, fmt.Errorf("minirmm-server %s: %s is missing", fs.Name(), names[len(got)])
	case len(got) > len(names):
		return nil, fmt.Errorf("minirmm-server %s: unexpected argument %q", fs.Name(), got[len(names)])
	}
	return got, nil
}

func cmdFingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	e, err := open(*cfgPath, false)
	if err != nil {
		return err
	}
	defer e.close()
	fmt.Println("CA fingerprint (SHA-256):", e.ca.RootFingerprint())
	fmt.Println("  as shown by browsers:  ", pki.FormatFingerprint(e.ca.RootFingerprint()))
	if pin, err := e.ca.ServerKeyPin(); err == nil {
		fmt.Println("Server key pin:          ", pin)
	}
	return nil
}

func cmdEnrollToken(args []string) error {
	fs := flag.NewFlagSet("enroll-token", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	label := fs.String("label", "", "label shown in the UI")
	uses := fs.Int("uses", 1, "number of uses; 0 = unlimited until expiry")
	ttl := fs.Duration("ttl", 24*time.Hour, "lifetime")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	e, err := open(*cfgPath, false)
	if err != nil {
		return err
	}
	defer e.close()
	secret, tok, err := e.st.CreateEnrollToken(context.Background(), *label, 0, *uses, *ttl, "cli")
	if err != nil {
		return err
	}
	_ = e.st.Audit(context.Background(), "cli", "enroll-token.create", "", fmt.Sprintf("id=%d label=%q uses=%d ttl=%s", tok.ID, *label, *uses, *ttl), "")
	fmt.Println(secret)
	fmt.Fprintf(os.Stderr, "expires %s; server %s; ca-fp %s\n", tok.ExpiresAt.Format(time.RFC3339), e.cfg.AgentServer, e.ca.RootFingerprint())
	return nil
}

func firstAdminLink(e *env, srv *httpd.Server) (string, error) {
	tok, err := e.st.CreateSetupLink(context.Background(), "", store.SetupFirstAdmin, store.Role{Name: store.RoleAdmin}, "system", 24*time.Hour)
	if err != nil {
		return "", err
	}
	_, port, _ := net.SplitHostPort(e.cfg.AdminListen)
	return srv.SetupURL(net.JoinHostPort(e.cfg.Hostname, port), tok), nil
}

func cmdAdmin(args []string) error {
	const usageAdmin = "usage: minirmm-server admin setup-link|list|add-user NAME|reset NAME [-config path]"
	if len(args) < 1 {
		return errors.New(usageAdmin)
	}
	sub := args[0]
	if sub == "setup-link" || sub == "list" {
		fs := flag.NewFlagSet("admin "+sub, flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultPath, "config file")
		if _, err := parse(fs, args[1:]); err != nil {
			return err
		}
		e, err := open(*cfgPath, false)
		if err != nil {
			return err
		}
		defer e.close()
		ctx := context.Background()
		if sub == "list" {
			users, err := e.st.ListUsers(ctx)
			if err != nil {
				return err
			}
			tenants, err := e.st.ListTenants(ctx)
			if err != nil {
				return err
			}
			for _, u := range users {
				totp := "no TOTP yet"
				if u.TOTPEnabled() {
					totp = "TOTP since " + u.TOTPEnabledAt.Format(time.DateOnly)
				}
				last := "never"
				if !u.LastLoginAt.IsZero() {
					last = u.LastLoginAt.Format(time.DateTime)
				}
				fmt.Printf("%-20s %-14s %-24s last login %s\n", u.Username, httpd.RolesAt(u.Roles, tenants), totp, last)
			}
			return nil
		}
		if n, _ := e.st.CountUsers(ctx); n > 0 {
			return errors.New("an admin already exists: add others from the dashboard (Users), or use `admin add-user`")
		}
		srv, err := httpd.New(e.cfg, e.pages, e.ca, e.box, e.log)
		if err != nil {
			return err
		}
		link, err := firstAdminLink(e, srv)
		if err != nil {
			return err
		}
		_ = e.st.Audit(ctx, "cli", "user.setup-link", "", "kind=first-admin", "")
		fmt.Println(link)
		fmt.Fprintln(os.Stderr, "Works once, for 24 hours. Any earlier first-admin link no longer works.")
		return nil
	}
	if sub != "add-user" && sub != "reset" {
		return errors.New(usageAdmin)
	}
	fs := flag.NewFlagSet("admin "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	names, err := parse(fs, args[1:], "NAME")
	if err != nil {
		return err
	}
	name := names[0]
	if !validUsername(name) {
		return errors.New("usernames are 1-32 characters: letters, digits, . _ -")
	}
	e, err := open(*cfgPath, false)
	if err != nil {
		return err
	}
	defer e.close()
	pw := auth.RandomPassword()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch sub {
	case "add-user":
		if err := e.st.CreateUser(ctx, name, hash); err != nil {
			return err
		}
		_ = e.st.Audit(ctx, "cli", "user.create", "", "user="+name, "")
		_ = e.st.ExpireFirstAdminLinks(ctx)
	case "reset":
		if err := e.st.ResetUser(ctx, name, hash); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no user %q", name)
		} else if err != nil {
			return err
		}
		_ = e.st.Audit(ctx, "cli", "user.reset", "", "user="+name, "")
	}
	fmt.Printf("user:     %s\npassword: %s\n", name, pw)
	fmt.Fprintln(os.Stderr, "Store this password now; it is not shown again. The user sets up an authenticator app at their next login.")
	return nil
}

func validUsername(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func cmdAgent(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: minirmm-server agent list|revoke ID [-config path]")
	}
	sub := args[0]
	var names []string
	if sub == "revoke" {
		names = []string{"ID"}
	}
	fs := flag.NewFlagSet("agent "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	given, err := parse(fs, args[1:], names...)
	if err != nil {
		return err
	}
	e, err := open(*cfgPath, false)
	if err != nil {
		return err
	}
	defer e.close()
	ctx := context.Background()
	switch sub {
	case "list":
		agents, err := e.st.ListAgents(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tHOSTNAME\tOS\tLAST SEEN\tCERT EXPIRES\tSTATE")
		for _, a := range agents {
			state := "active"
			if a.Revoked() {
				state = "revoked"
			}
			seen := "never"
			if !a.LastSeen.IsZero() {
				seen = a.LastSeen.Format(time.DateTime)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.Hostname, a.OSPretty, seen, a.CertNotAfter.Format(time.DateOnly), state)
		}
		fmt.Fprintf(os.Stderr, "A running server writes check-ins every %d minutes: LAST SEEN can be that far behind the dashboard.\n", store.FlushEvery/time.Minute)
		return tw.Flush()
	case "revoke":
		id := given[0]
		if err := e.st.RevokeAgent(ctx, id); errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no agent %q", id)
		} else if err != nil {
			return err
		}
		_ = e.st.Audit(ctx, "cli", "agent.revoke", id, "", "")
		fmt.Println("revoked", id)
		return nil
	default:
		return fmt.Errorf("unknown agent command %q", sub)
	}
}

func cmdRelease(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: minirmm-server release import DIR | release list [-config path]")
	}
	sub := args[0]
	var names []string
	if sub == "import" {
		names = []string{"DIR"}
	}
	fs := flag.NewFlagSet("release "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	given, err := parse(fs, args[1:], names...)
	if err != nil {
		return err
	}
	e, err := open(*cfgPath, false)
	if err != nil {
		return err
	}
	defer e.close()
	ctx := context.Background()
	switch sub {
	case "import":
		added, skipped, err := releases.ImportDir(ctx, e.st, e.cfg.DataDir, string(e.cfg.ReleasePubKey), given[0], "cli")
		for _, r := range added {
			_ = e.st.Audit(ctx, "cli", "release.import", "", fmt.Sprintf("version=%s platform=%s sha256=%s", r.Version, r.Platform, r.SHA256), "")
			fmt.Printf("imported %s %s (signature OK)\n", r.Version, r.Platform)
		}
		for _, s := range skipped {
			fmt.Println("skipped", s)
		}
		return err
	case "list":
		rs, err := e.st.ListReleases(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "VERSION\tPLATFORM\tSHA256\tIMPORTED\tSTATE")
		for _, r := range rs {
			state := "offered"
			if r.Withdrawn() {
				state = "withdrawn"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Version, r.Platform, r.SHA256[:12], r.CreatedAt.Format(time.DateTime), state)
		}
		return tw.Flush()
	}
	return fmt.Errorf("unknown release command %q", sub)
}
