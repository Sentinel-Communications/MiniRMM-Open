package main

import (
	"errors"
	"flag"
	"fmt"
	"runtime"

	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// cmdScripts allows or refuses saved scripts in this host's config.
func cmdScripts(args []string) error {
	usage := errors.New("usage: minirmm-agent scripts on | off | auto | status")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("scripts", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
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
		fmt.Println("saved scripts: " + describeScripts(cfg.Scripts))
		return nil
	case "auto":
		cfg.Scripts.Enabled = nil
	case "on", "off":
		v := args[0] == "on"
		cfg.Scripts.Enabled = &v
	default:
		return usage
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Write(*cfgPath); err != nil {
		return err
	}
	fmt.Println("Saved scripts: " + describeScripts(cfg.Scripts) + ".")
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

func describeScripts(s config.Scripts) string {
	acct := "root"
	if runtime.GOOS == "windows" {
		acct = "SYSTEM"
	}
	switch s.Mode() {
	case api.ScriptsOn:
		return "allowed, as " + acct
	case api.ScriptsOff:
		return "off, whatever the server's settings say"
	}
	return "allowed as " + acct + " only while the server allows them on all hosts"
}
