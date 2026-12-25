//go:build windows

package command

import (
	"os/exec"
	"time"
)

// Quiet: a cumulative update can install for hours without a word, so
// only the job's own time limit counts here.
var Quiet = 24 * time.Hour

func ownGroup(*exec.Cmd)   {}
func ownSession(*exec.Cmd) {}

// Windows leaves the programs a service started alone when it stops.
var (
	diesWithAgent = func() bool { return false }
	apart         = func() []string { return nil }
)
