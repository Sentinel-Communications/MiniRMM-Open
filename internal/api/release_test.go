package api

import "testing"

func TestReleased(t *testing.T) {
	for _, c := range []struct {
		distro, version string
		out             bool
	}{{"debian", "12", true}, {"debian", "13", false}, {"ubuntu", "22.04", true}, {"ubuntu", "24.04", true}} {
		_, to, ok := NextRelease(c.distro, c.version)
		if !ok || Released(to) != c.out {
			t.Errorf("%s %s → %v: released %v", c.distro, c.version, to, Released(to))
		}
	}
}
