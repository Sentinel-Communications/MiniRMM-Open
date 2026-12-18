//go:build windows

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
)

const scriptExt = ".ps1"

// scriptBytes adds a byte order mark: Windows PowerShell 5.1 reads a file
// without one in the ANSI code page.
func scriptBytes(body string) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, body...) }

// scriptCommand runs Windows PowerShell. A timeout stops PowerShell; what
// it started in the background may live on.
func scriptCommand(ctx context.Context, path string) *exec.Cmd {
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	return exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
}

func scriptEnv() []string { return os.Environ() }
