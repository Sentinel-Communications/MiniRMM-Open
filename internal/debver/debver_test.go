package debver

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0-1", 0},
		{"1.0-1", "1.0+dfsg-1", -1}, // the revision is not part of the upstream version
		{"6.1.112-1", "6.1.112+1", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0-1~deb12u1", "1.0-1", -1},
		{"3.0.20-1~deb12u2", "3.0.22-1~deb12u2", -1},
		{"3.0.9-1", "3.0.10-1", -1},
		{"1.0", "1.0-0", 0},
		{"1.0-1ubuntu1", "1.0-1", 1},
		{"1.0-1+b2", "1.0-1", 1},
		{"6.12.8-1-pve", "6.12.8-10-pve", -1},
		{"5.2.37-2", "5.2.37-10", -1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}
