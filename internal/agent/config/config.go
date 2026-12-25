// Package config loads /etc/minirmm/agent.yaml.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// DefaultPath is where the agent looks for its config file.
var DefaultPath = osutil.ConfigPath

// Config is the agent's local configuration. Settings that limit what the
// server can make this agent do live here, never on the server.
type Config struct {
	// Server is host:port of the server's agent listener on the LAN. It may
	// be empty for an agent in tunnel mode that never reaches the LAN.
	Server string `yaml:"server"`
	// CAFingerprint is the SHA-256 of the server's root CA, from the install
	// command. The agent refuses any server that does not chain to it.
	CAFingerprint string `yaml:"ca_fp"`
	// Transport is lan (mTLS to Server), tunnel (HTTPS through Cloudflare)
	// or auto (LAN first, tunnel when the LAN path fails). The server can
	// override it per agent from the dashboard.
	Transport string `yaml:"transport"`
	// Tunnel settings. Normally the server pushes them over an authenticated
	// check-in (and pushes a new service token when it is rotated); set them
	// here only for an agent that has to reach the server through the tunnel
	// from the start. Pushed settings take precedence once received.
	TunnelURL          string `yaml:"tunnel_url,omitempty"`
	TunnelClientID     string `yaml:"tunnel_client_id,omitempty"`
	TunnelClientSecret string `yaml:"tunnel_client_secret,omitempty"`
	// CheckinInterval is the default; the server may shorten it per reply.
	CheckinInterval time.Duration `yaml:"checkin_interval"`
	// StateDir holds the identity, the CA copy and the job journal.
	StateDir string `yaml:"state_dir"`
	// PVEHostJobs allows Proxmox host-only jobs on this node. Only the
	// node's admin can set it; the server cannot.
	PVEHostJobs bool `yaml:"pve_host_jobs"`
	// ReleaseUpgrades allows release upgrades (Debian 12 → 13 and so on).
	// On by default; false refuses them here whatever the server asks.
	ReleaseUpgrades bool `yaml:"release_upgrades"`
	// WindowsUpdateControl (Windows): set Windows Update to "download,
	// don't install" so only MiniRMM installs updates and restarts. On by
	// default; false leaves Windows Update's settings alone.
	WindowsUpdateControl bool `yaml:"windows_update_control"`
	// RemoteConsole allows an admin to open a shell on this host from the
	// dashboard. When it doesn't say, the server's "all hosts" setting
	// decides; an explicit "enabled: false" always wins. Left out of the file when unset, since older agents
	// refuse settings they don't know.
	RemoteConsole RemoteConsole `yaml:"remote_console,omitempty"`
	// Scripts allows the dashboard's saved scripts to run here, as root
	// (Linux) or SYSTEM (Windows). Like the console: unset follows the
	// server's "all hosts" setting, "enabled: false" always wins.
	Scripts Scripts `yaml:"scripts,omitempty"`
	// ContainerUpdates: false refuses updates of Docker Compose projects
	// from the dashboard. Left out of the file when unset (on).
	ContainerUpdates *bool `yaml:"container_updates,omitempty"`
	// ProgramUpdates (Windows): false doesn't look for updates of other
	// programs with winget, and refuses them. Left out when unset (on).
	ProgramUpdates *bool `yaml:"program_updates,omitempty"`
	// LogLevel is debug, info, warn or error.
	LogLevel string `yaml:"log_level"`
}

// RemoteConsole is the host's say over remote consoles.
type RemoteConsole struct {
	// Enabled: unset follows the server's "all hosts" setting.
	Enabled *bool `yaml:"enabled,omitempty"`
	// User is the local account the shell runs as (Linux; default root).
	// On Windows it always runs as SYSTEM.
	User string `yaml:"user,omitempty"`
	// MaxSessions open at the same time (default 1).
	MaxSessions int `yaml:"max_sessions,omitempty"`
	// MaxDuration of a session, whatever the server says (default 4h).
	MaxDuration time.Duration `yaml:"max_duration,omitempty"`
}

// Mode is what the config says: api.ConsoleOn, ConsoleOff or ConsoleAuto.
func (r RemoteConsole) Mode() string {
	switch {
	case r.Enabled == nil:
		return api.ConsoleAuto
	case *r.Enabled:
		return api.ConsoleOn
	}
	return api.ConsoleOff
}

// Scripts is the host's say over saved scripts.
type Scripts struct {
	Enabled *bool `yaml:"enabled,omitempty"`
}

// Mode is what the config says: api.ScriptsOn, ScriptsOff or ScriptsAuto.
func (s Scripts) Mode() string {
	switch {
	case s.Enabled == nil:
		return api.ScriptsAuto
	case *s.Enabled:
		return api.ScriptsOn
	}
	return api.ScriptsOff
}

// Account is the account shells run as.
func (r RemoteConsole) Account() string {
	switch {
	case runtime.GOOS == "windows":
		return "SYSTEM"
	case r.User == "":
		return "root"
	}
	return r.User
}

// Sessions is MaxSessions with its default.
func (r RemoteConsole) Sessions() int {
	if r.MaxSessions == 0 {
		return 1
	}
	return r.MaxSessions
}

// Duration is MaxDuration with its default.
func (r RemoteConsole) Duration() time.Duration {
	if r.MaxDuration == 0 {
		return 4 * time.Hour
	}
	return r.MaxDuration
}

func (r RemoteConsole) validate() error {
	if r.User != "" && runtime.GOOS == "windows" {
		return errors.New("remote_console.user is for Linux: on Windows consoles run as SYSTEM")
	}
	if r.MaxSessions < 0 || r.MaxSessions > 10 {
		return errors.New("remote_console.max_sessions must be 1 to 10")
	}
	if r.MaxDuration != 0 && (r.MaxDuration < time.Minute || r.MaxDuration > 24*time.Hour) {
		return errors.New("remote_console.max_duration must be between 1m and 24h")
	}
	return nil
}

// Defaults returns the default config.
func Defaults() Config {
	return Config{
		Transport:       "auto",
		CheckinInterval: 60 * time.Second,
		StateDir:        osutil.StateDir,
		LogLevel:        "info",
		ReleaseUpgrades: true,

		WindowsUpdateControl: true,
	}
}

var fpRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NormalizeFingerprint accepts hex with or without colons, any case.
func NormalizeFingerprint(s string) (string, error) {
	fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	if !fpRE.MatchString(fp) {
		return "", errors.New("CA fingerprint must be 64 hex characters (SHA-256)")
	}
	return fp, nil
}

// Load reads and validates the config file.
func Load(path string) (*Config, error) {
	c := Defaults()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate checks and normalizes the config.
func (c *Config) Validate() error {
	if c.Server == "" && c.Transport != "tunnel" {
		return errors.New("server (host:port) is required unless transport is tunnel")
	}
	if c.Server != "" {
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return fmt.Errorf("server must be host:port: %w", err)
		}
	}
	fp, err := NormalizeFingerprint(c.CAFingerprint)
	if err != nil {
		return err
	}
	c.CAFingerprint = fp
	switch c.Transport {
	case "lan", "tunnel", "auto":
	default:
		return fmt.Errorf("transport must be lan, tunnel or auto, not %q", c.Transport)
	}
	if c.TunnelURL != "" {
		u, err := api.NormalizeTunnelURL(c.TunnelURL)
		if err != nil {
			return err
		}
		c.TunnelURL = u
		if c.TunnelClientID == "" || c.TunnelClientSecret == "" {
			return errors.New("tunnel_url needs tunnel_client_id and tunnel_client_secret (the Cloudflare Access service token)")
		}
	}
	if c.Server == "" && c.TunnelURL == "" {
		return errors.New("transport tunnel without a server address needs tunnel_url, tunnel_client_id and tunnel_client_secret")
	}
	if c.CheckinInterval < 5*time.Second {
		return errors.New("checkin_interval must be at least 5s")
	}
	if !filepath.IsAbs(c.StateDir) {
		return errors.New("state_dir must be an absolute path")
	}
	return c.RemoteConsole.validate()
}

// Write saves the config with mode 0600 (it may later hold the Cloudflare
// service token).
func (c *Config) Write(path string) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := osutil.ConfigDir(filepath.Dir(path)); err != nil {
		return err
	}
	hdr := "# MiniRMM agent configuration. Written by `minirmm-agent enroll`; safe to edit.\n" +
		"# pve_host_jobs: set true only on Proxmox nodes that MiniRMM may put into\n" +
		"# maintenance, evacuate and patch. The server cannot change this.\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(hdr), b...), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
