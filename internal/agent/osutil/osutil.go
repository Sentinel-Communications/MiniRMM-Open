// Package osutil holds the few operating-system differences the agent
// needs outside its feature code: where its files live, how its private
// directories are locked down, and whether it runs with admin rights.
package osutil

import (
	"os"
	"path/filepath"
)

// PowerShell is Windows PowerShell 5.1 by its full path, never from PATH.
func PowerShell() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}
