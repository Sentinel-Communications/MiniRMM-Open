//go:build !windows

package main

import "errors"

// runAsService: on Linux, systemd or OpenRC run `minirmm-agent run` as a
// plain process, so there's nothing to do here.
func runAsService(string) (bool, error) { return false, nil }

func cmdService([]string) error {
	return errors.New("the service command is for Windows; on Linux install.sh sets up the systemd or OpenRC service")
}

const serviceUsage = ""
