//go:build !windows

package agent

import (
	"context"
	"errors"
	"os/exec"
	"strings"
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
	out, err := exec.CommandContext(ctx, cmd, args...).CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(out)) + " (" + err.Error() + ")")
	}
	return nil
}
