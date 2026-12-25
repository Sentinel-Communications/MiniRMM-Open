//go:build windows

package osutil

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The TestWindows tests need a real Windows: the windows job in test.yml
// runs them, once as the 64-bit and once as the 32-bit agent.

func TestWindowsSinceBoot(t *testing.T) {
	a := SinceBoot()
	time.Sleep(1500 * time.Millisecond)
	b := SinceBoot()
	t.Logf("up %s", b)
	if a <= 0 || b > 365*24*time.Hour || b-a < time.Second || b-a > time.Minute {
		t.Errorf("up %s, and 1.5 seconds later %s", a, b)
	}
}

func TestWindowsSecureDir(t *testing.T) {
	if !IsAdmin() {
		t.Skip("needs administrator rights")
	}
	dir := t.TempDir()
	if err := SecureDir(dir); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	if !strings.HasPrefix(s, "O:BA") || !strings.Contains(s, "D:P") || strings.Count(s, "(") != 2 || !strings.Contains(s, "FA;;;SY)") || !strings.Contains(s, "FA;;;BA)") {
		t.Errorf("not private: %s", s)
	}
}
