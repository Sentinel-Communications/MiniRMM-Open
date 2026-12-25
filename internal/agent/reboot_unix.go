//go:build !windows

package agent

import (
	"context"
	"errors"
	"os/exec"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
)

// systemReboot asks init to reboot: systemd, else OpenRC/busybox.
func systemReboot(ctx context.Context) error {
	cmd := "reboot"
	if _, err := exec.LookPath("systemctl"); err == nil {
		cmd = "systemctl"
	}
	args := []string{}
	if cmd == "systemctl" {
		args = []string{"reboot"}
	}
	out, err := command.New(ctx, cmd, args...).CombinedOutput()
	if err = command.OK(err); err != nil {
		return errors.New(strings.TrimSpace(string(out)) + " (" + err.Error() + ")")
	}
	return nil
}
