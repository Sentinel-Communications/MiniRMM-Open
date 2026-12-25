//go:build windows

package journal

import "testing"

func TestWindowsBootID(t *testing.T) {
	a, b := systemBootID(), systemBootID()
	t.Log(a)
	if a == "" || a != b {
		t.Errorf("%q, then %q", a, b)
	}
}
