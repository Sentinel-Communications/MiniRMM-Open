//go:build !windows

package osutil

import "os"

// ConfigPath and StateDir are the defaults for the agent's config file and
// state directory.
const (
	ConfigPath = "/etc/minirmm/agent.yaml"
	StateDir   = "/var/lib/minirmm-agent"
)

// SecureDir creates dir if needed and makes it private to root (0700).
// MkdirAll leaves an existing directory's mode alone, so it is tightened
// every time: the state dir holds the private key and token.
func SecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// ConfigDir creates the config file's directory. On Linux it stays 0755
// (/etc/minirmm); the file itself is 0600.
func ConfigDir(dir string) error { return os.MkdirAll(dir, 0o755) }

// IsAdmin reports whether the process runs as root.
func IsAdmin() bool { return os.Geteuid() == 0 }
