//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
)

// systemReboot restarts Windows in 30 seconds, with a notice for anyone
// logged on, recorded as a planned restart. shutdown.exe is run by its
// full path, never looked up in PATH.
func systemReboot(ctx context.Context) error {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	exe := filepath.Join(root, "System32", "shutdown.exe")
	out, err := command.New(ctx, exe, "/r", "/t", "30", "/d", "p:0:0",
		"/c", "MiniRMM: restart requested from the dashboard").CombinedOutput()
	if err = command.OK(err); err != nil {
		return errors.New(strings.TrimSpace(string(out)) + " (" + err.Error() + ")")
	}
	return nil
}
