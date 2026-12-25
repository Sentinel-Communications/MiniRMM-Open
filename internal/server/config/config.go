// Package config loads /etc/minirmm/server.yaml: the settings the server
// needs before it can open its database. Everything editable in the UI lives
// in the database instead.
package config

import (
	"errors"
	"fmt"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultPath is where the server looks for its config file.
const DefaultPath = "/etc/minirmm/server.yaml"

// Config is the server's startup configuration.
type Config struct {
	// DataDir holds the database, the PKI, the secret key and downloads.
	DataDir string `yaml:"data_dir"`

	// AdminListen serves the dashboard and admin API (HTTPS).
	AdminListen string `yaml:"admin_listen"`
	// AgentListen serves /api/agent/* with mutual TLS.
	AgentListen string `yaml:"agent_listen"`
	// TunnelListen serves /api/agent/* in plain HTTP for cloudflared, e.g.
	// 127.0.0.1:8080. Empty (the default) turns the tunnel listener off.
	TunnelListen string `yaml:"tunnel_listen"`
	// Cloudflare Access settings for the tunnel listener. The server checks
	// the Cf-Access-Jwt-Assertion header Cloudflare adds to every request
	// that passed Access: signed by the team's keys, for this application's
	// AUD tag, not expired.
	TunnelAccessTeamDomain string `yaml:"tunnel_access_team_domain"` // e.g. myteam.cloudflareaccess.com
	TunnelAccessAUD        string `yaml:"tunnel_access_aud"`         // the Access application's AUD tag
	// TunnelRequireAccessJWT can be set false to skip the check (not
	// recommended: then anything on the server that can reach the listener
	// needs only an agent token).
	TunnelRequireAccessJWT *bool `yaml:"tunnel_require_access_jwt"`

	// Hostname and DNSNames go into the server certificate. Hostname
	// defaults to the machine's hostname.
	Hostname string   `yaml:"hostname"`
	DNSNames []string `yaml:"dns_names"`
	// IPs go into the server certificate. Default: every non-loopback IPv4
	// address of the machine.
	IPs []string `yaml:"ips"`

	// AgentServer is the host:port agents are told to connect to (shown in
	// the install one-liner). Default: first of DNSNames, else first IP, with
	// the agent listener's port.
	AgentServer string `yaml:"agent_server"`

	// Name constraints written into the root CA when it is first created.
	// They cannot be changed afterwards without a new CA. Defaults: the
	// hostname, the parent domains of DNSNames, and the /24 (IPv4) or /64
	// (IPv6) networks of the server's IPs.
	CAPermittedDNS  []string `yaml:"ca_permitted_dns"`
	CAPermittedNets []string `yaml:"ca_permitted_nets"`

	AgentCertLifetime time.Duration `yaml:"agent_cert_lifetime"`
	CheckinInterval   time.Duration `yaml:"checkin_interval"`
	// ScanInterval is how often agents scan packages on their own.
	ScanInterval       time.Duration `yaml:"scan_interval"`
	OfflineAfterMissed int           `yaml:"offline_after_missed"`
	SessionLifetime    time.Duration `yaml:"session_lifetime"`

	// HistoryDays is how long finished jobs and runs are kept, AuditDays
	// how long audit entries are (0: for good).
	HistoryDays int `yaml:"history_days"`
	AuditDays   int `yaml:"audit_days"`

	// LogLevel is debug, info, warn or error.
	LogLevel string `yaml:"log_level"`

	// ReleasePubKey holds the base64 ed25519 public keys agent releases may
	// be signed with: one key, several separated by commas, or a YAML list.
	// Empty: the keys built into the server (the same ones built into the
	// agents).
	ReleasePubKey KeyList `yaml:"release_pubkey"`

	// Backups (minirmm-server backup). BackupRecipient is the age public
	// key (age1…) backups are encrypted to; its secret key is kept off the
	// server. BackupDir defaults to <data_dir>/backups; BackupKeep is how
	// many backups are kept there (default 14).
	BackupRecipient string `yaml:"backup_recipient"`
	BackupDir       string `yaml:"backup_dir"`
	BackupKeep      int    `yaml:"backup_keep"`
}

// Defaults returns a config with every default filled in except the ones
// that depend on the machine (see Resolve).
func Defaults() Config {
	return Config{
		DataDir:            "/var/lib/minirmm",
		AdminListen:        ":8443",
		AgentListen:        ":8444",
		AgentCertLifetime:  90 * 24 * time.Hour,
		CheckinInterval:    60 * time.Second,
		ScanInterval:       6 * time.Hour,
		OfflineAfterMissed: 3,
		SessionLifetime:    12 * time.Hour,
		HistoryDays:        90,
		AuditDays:          365,
		LogLevel:           "info",
		BackupKeep:         14,
	}
}

// Load reads the file at path over the defaults and resolves machine-dependent
// defaults. The file at DefaultPath may be missing: the defaults are used. Any
// other has to be there, or a typing error would lead to the installed
// server's data.
func Load(path string) (*Config, error) {
	c := Defaults()
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && path == DefaultPath:
	case err != nil:
		return nil, err
	default:
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	}
	if err := c.Resolve(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &c, nil
}

// Resolve fills machine-dependent defaults and validates.
func (c *Config) Resolve() error {
	if c.BackupDir == "" {
		c.BackupDir = filepath.Join(c.DataDir, "backups")
	}
	if c.BackupKeep < 1 {
		return fmt.Errorf("backup_keep: %d; keep at least 1", c.BackupKeep)
	}
	if c.ReleasePubKey == "" {
		c.ReleasePubKey = KeyList(release.PublicKey)
	}
	if c.ReleasePubKey != "" {
		if _, err := release.ParsePublicKeys(string(c.ReleasePubKey)); err != nil {
			return fmt.Errorf("release_pubkey: %w", err)
		}
	}
	if c.Hostname == "" {
		h, err := os.Hostname()
		if err != nil {
			return err
		}
		c.Hostname = h
	}
	c.Hostname = strings.ToLower(c.Hostname)
	if len(c.IPs) == 0 {
		ips, err := localIPv4s()
		if err != nil {
			return err
		}
		for _, ip := range ips {
			c.IPs = append(c.IPs, ip.String())
		}
	}
	for _, s := range c.IPs {
		if net.ParseIP(s) == nil {
			return fmt.Errorf("ips: %q is not an IP address", s)
		}
	}
	if c.AgentServer == "" {
		_, port, err := net.SplitHostPort(c.AgentListen)
		if err != nil {
			return fmt.Errorf("agent_listen: %w", err)
		}
		host := ""
		switch {
		case len(c.DNSNames) > 0:
			host = c.DNSNames[0]
		case len(c.IPs) > 0:
			host = c.IPs[0]
		default:
			host = c.Hostname
		}
		c.AgentServer = net.JoinHostPort(host, port)
	}
	if len(c.CAPermittedDNS) == 0 {
		c.CAPermittedDNS = DefaultPermittedDNS(c.Hostname, c.DNSNames)
	}
	if len(c.CAPermittedNets) == 0 {
		for _, s := range c.IPs {
			c.CAPermittedNets = append(c.CAPermittedNets, DefaultPermittedNet(net.ParseIP(s)).String())
		}
	}
	for _, s := range c.CAPermittedNets {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("ca_permitted_nets: %w", err)
		}
	}
	if c.AgentCertLifetime < 24*time.Hour {
		return errors.New("agent_cert_lifetime must be at least 24h")
	}
	if c.TunnelListen != "" {
		host, _, err := net.SplitHostPort(c.TunnelListen)
		if err != nil {
			return fmt.Errorf("tunnel_listen: %w", err)
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("tunnel_listen must be a loopback address (it is plain HTTP for cloudflared on this machine)")
		}
		if c.RequireAccessJWT() && (c.TunnelAccessTeamDomain == "" || c.TunnelAccessAUD == "") {
			return errors.New("tunnel_listen needs tunnel_access_team_domain and tunnel_access_aud (or tunnel_require_access_jwt: false)")
		}
		c.TunnelAccessTeamDomain = strings.TrimSuffix(strings.TrimPrefix(c.TunnelAccessTeamDomain, "https://"), "/")
	}
	if c.ScanInterval < 15*time.Minute || c.ScanInterval > 7*24*time.Hour {
		return errors.New("scan_interval must be between 15m and 168h")
	}
	if c.CheckinInterval < 5*time.Second {
		return errors.New("checkin_interval must be at least 5s")
	}
	if c.OfflineAfterMissed < 1 {
		return errors.New("offline_after_missed must be at least 1")
	}
	if c.SessionLifetime < 5*time.Minute || c.SessionLifetime > 90*24*time.Hour {
		return errors.New("session_lifetime must be between 5m and 2160h")
	}
	if c.HistoryDays < 7 {
		return errors.New("history_days must be at least 7")
	}
	if c.AuditDays != 0 && c.AuditDays < 30 {
		return errors.New("audit_days must be at least 30, or 0 to keep the audit log for good")
	}
	return nil
}

// RequireAccessJWT reports whether the tunnel listener checks Cloudflare
// Access tokens (default true).
func (c *Config) RequireAccessJWT() bool {
	return c.TunnelRequireAccessJWT == nil || *c.TunnelRequireAccessJWT
}

// CertDNSNames returns the DNS names for the server certificate.
func (c *Config) CertDNSNames() []string {
	out := []string{c.Hostname}
	for _, n := range c.DNSNames {
		if !contains(out, strings.ToLower(n)) {
			out = append(out, strings.ToLower(n))
		}
	}
	return out
}

// CertIPs returns the IPs for the server certificate.
func (c *Config) CertIPs() []net.IP {
	var out []net.IP
	for _, s := range c.IPs {
		out = append(out, net.ParseIP(s))
	}
	return out
}

// PermittedNets parses CAPermittedNets.
func (c *Config) PermittedNets() []*net.IPNet {
	var out []*net.IPNet
	for _, s := range c.CAPermittedNets {
		_, n, _ := net.ParseCIDR(s)
		out = append(out, n)
	}
	return out
}

// OfflineAfter is how long without a check-in before an agent is offline.
func (c *Config) OfflineAfter() time.Duration {
	return time.Duration(c.OfflineAfterMissed) * c.CheckinInterval
}

// DefaultPermittedDNS is the hostname plus the parent domain of each DNS name
// (minirmm.home.arpa -> home.arpa), so the server can be renamed within its
// domain.
func DefaultPermittedDNS(hostname string, dnsNames []string) []string {
	out := []string{strings.ToLower(hostname)}
	for _, n := range dnsNames {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		d := n
		if i := strings.IndexByte(n, '.'); i > 0 && strings.Contains(n[i+1:], ".") {
			d = n[i+1:]
		}
		if !contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// DefaultPermittedNet is the /24 around an IPv4 address or the /64 around an
// IPv6 address.
func DefaultPermittedNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		m := net.CIDRMask(24, 32)
		return &net.IPNet{IP: v4.Mask(m), Mask: m}
	}
	m := net.CIDRMask(64, 128)
	return &net.IPNet{IP: ip.Mask(m), Mask: m}
}

func localIPv4s() ([]net.IP, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
				out = append(out, n.IP.To4())
			}
		}
	}
	return out, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// KeyList is a comma-separated list of keys. In YAML it may be written as
// one string (one key, or several separated by commas) or as a list.
type KeyList string

// UnmarshalYAML accepts a string or a list of strings.
func (k *KeyList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*k = KeyList(strings.TrimSpace(n.Value))
		return nil
	case yaml.SequenceNode:
		var parts []string
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: release keys must be strings", c.Line)
			}
			if v := strings.TrimSpace(c.Value); v != "" {
				parts = append(parts, v)
			}
		}
		*k = KeyList(strings.Join(parts, ","))
		return nil
	}
	return fmt.Errorf("line %d: release keys must be a string or a list", n.Line)
}
