package facts

import (
	"testing"
	"time"
)

// BootTime is in the past and matches /proc/uptime.
func TestBootTime(t *testing.T) {
	b := BootTime()
	if b.IsZero() {
		t.Skip("no /proc/uptime")
	}
	if !b.Before(time.Now()) || time.Since(b) < time.Duration(uptimeSec()-2)*time.Second || time.Since(b) > time.Duration(uptimeSec()+2)*time.Second {
		t.Fatalf("boot time %v, uptime %ds", b, uptimeSec())
	}
	t.Logf("booted %s", b.UTC().Format(time.RFC3339))
}
