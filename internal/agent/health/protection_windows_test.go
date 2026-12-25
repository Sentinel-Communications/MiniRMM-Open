//go:build windows

package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
)

// TestWindowsProtection runs the script on a real Windows, and compares its
// answers with what can be told in another way.
func TestWindowsProtection(t *testing.T) {
	if osutil.Emulated() {
		t.Skip("a 32-bit PowerShell doesn't see everything on a 64-bit Windows; the agent refuses to be installed that way")
	}
	if !osutil.IsAdmin() {
		t.Skip("needs administrator rights")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	start := time.Now()
	p := Protection(ctx, PowerShell(t.TempDir()), start)
	b, _ := json.Marshal(p)
	t.Logf("%s", b)
	if os.Getenv("GITHUB_ACTIONS") == "true" { // for everybody to read
		fmt.Printf("::notice title=Defender and BitLocker (%s)::%s\n", time.Since(start).Round(time.Second), strings.ReplaceAll(string(b), "%", "%25"))
	}
	if p.Error != "" || p.DefenderError != "" || p.DrivesError != "" {
		t.Errorf("can't be read: %q, Defender: %q, drives: %q", p.Error, p.DefenderError, p.DrivesError)
	}
	switch d := p.Defender; {
	case (d != nil) != serviceExists(t, "WinDefend"):
		t.Errorf("Defender is installed: %v", d == nil)
	case d != nil && d.On:
		if !regexp.MustCompile(`^1\.\d+\.\d+\.\d+$`).MatchString(d.Definitions) || d.DefinitionsAt.Year() < 2020 || d.DefinitionsAt.After(start.Add(24*time.Hour)) {
			t.Errorf("definitions %q from %s", d.Definitions, d.DefinitionsAt)
		}
		if d.ThreatsError != "" {
			t.Errorf("threats: %s", d.ThreatsError)
		}
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	kind, _, err := k.GetStringValue("InstallationType")
	if err != nil {
		t.Fatal(err)
	}
	if client := kind == "Client"; p.OthersKnown != client {
		t.Errorf("%s: other antivirus programs known: %v", kind, p.OthersKnown)
	}
	// BitLocker's service comes with it.
	if bitlocker := serviceExists(t, "BDESVC"); p.DrivesKnown != bitlocker {
		t.Errorf("BitLocker is installed: %v, drives known: %v", bitlocker, p.DrivesKnown)
	}
	system := 0
	for _, d := range p.Drives {
		if d.System {
			system++
		}
	}
	if p.DrivesKnown && system != 1 {
		t.Errorf("%d Windows drives", system)
	}
}

func serviceExists(t *testing.T, name string) bool {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false
	}
	if err == nil {
		s.Close()
	}
	return true // even if it can't be opened
}
