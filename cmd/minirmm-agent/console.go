package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// cmdConsole turns remote consoles on or off in this host's config.
func cmdConsole(args []string) error {
	usage := errors.New("usage: minirmm-agent console on [--user NAME] | off | auto [--user NAME] | status")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("console", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	user := fs.String("user", "", "local account the shell runs as (Linux; default root)")
	_ = fs.Parse(args[1:])
	if !osutil.IsAdmin() {
		return errors.New("run this as root (Linux) or from an elevated PowerShell (Windows)")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	switch args[0] {
	case "status":
		fmt.Println("remote consoles: " + describeConsole(cfg.RemoteConsole))
		return nil
	case "on", "auto":
		cfg.RemoteConsole.Enabled = nil // auto
		if args[0] == "on" {
			on := true
			cfg.RemoteConsole.Enabled = &on
		}
		if *user != "" {
			cfg.RemoteConsole.User = *user
		}
	case "off":
		off := false
		cfg.RemoteConsole.Enabled = &off
	default:
		return usage
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Write(*cfgPath); err != nil {
		return err
	}
	fmt.Println("Remote consoles: " + describeConsole(cfg.RemoteConsole) + ".")
	if cfg.RemoteConsole.Mode() != api.ConsoleOff {
		fmt.Println("Anyone who can open one from the MiniRMM dashboard has that account's rights here.")
	}
	fmt.Println("Restart the agent to apply it:")
	switch {
	case runtime.GOOS == "windows":
		fmt.Printf("  Restart-Service %s\n", selfupdate.ServiceName)
	case exists("/run/systemd/system"):
		fmt.Println("  systemctl restart minirmm-agent")
	default:
		fmt.Println("  rc-service minirmm-agent restart")
	}
	return nil
}

func describeConsole(r config.RemoteConsole) string {
	switch r.Mode() {
	case api.ConsoleOn:
		return "allowed, as " + r.Account()
	case api.ConsoleOff:
		return "off, whatever the server's settings say"
	}
	return "allowed as " + r.Account() + " only while the server allows them on all hosts"
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
