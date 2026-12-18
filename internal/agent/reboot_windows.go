//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	out, err := exec.CommandContext(ctx, exe, "/r", "/t", "30", "/d", "p:0:0",
		"/c", "MiniRMM: restart requested from the dashboard").CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(out)) + " (" + err.Error() + ")")
	}
	return nil
}
