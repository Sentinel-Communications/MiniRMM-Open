package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRemoteConsole(t *testing.T) {
	base := "server: 10.0.0.1:8444\nca_fp: " + strings.Repeat("ab", 32) + "\nstate_dir: " + t.TempDir() + "\n"
	p := filepath.Join(t.TempDir(), "agent.yaml")
	load := func(extra string) (*Config, error) {
		if err := os.WriteFile(p, []byte(base+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(p)
	}
	c, err := load("")
	if err != nil || c.RemoteConsole.Mode() != "auto" || c.RemoteConsole.Sessions() != 1 || c.RemoteConsole.Duration() != 4*time.Hour {
		t.Fatalf("default: %+v %v", c, err)
	}
	// Unset, it stays out of the file: agents before 0.15 refuse settings
	// they don't know, and a rollback must still start.
	if err := c.Write(p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); strings.Contains(string(b), "remote_console") {
		t.Errorf("written although unset:\n%s", b)
	}
	if c, err = load("remote_console:\n  enabled: true\n  max_duration: 30m\n"); err != nil || c.RemoteConsole.Mode() != "on" || c.RemoteConsole.Duration() != 30*time.Minute {
		t.Errorf("on: %+v %v", c, err)
	}
	// An explicit "off" survives being written: the server must not win.
	if c, err = load("remote_console:\n  enabled: false\n"); err != nil || c.RemoteConsole.Mode() != "off" {
		t.Fatalf("off: %+v %v", c, err)
	}
	if err := c.Write(p); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(p); err != nil || c.RemoteConsole.Mode() != "off" {
		t.Errorf("off, written and read: %+v %v", c, err)
	}
	if c, err = load("remote_console:\n  user: nobody\n"); err != nil || c.RemoteConsole.Mode() != "auto" || c.RemoteConsole.User != "nobody" {
		t.Errorf("only a user: %+v %v", c, err)
	}
	for _, bad := range []string{"max_sessions: 99", "max_duration: 48h", "max_duration: 1s", "enable: true"} {
		if _, err := load("remote_console:\n  " + bad + "\n"); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
