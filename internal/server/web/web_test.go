package web

import (
	"testing"
	"time"
)

func TestAgo(t *testing.T) {
	now := time.Now()
	for want, at := range map[string]time.Time{"never": {}, "5m ago": now.Add(-5*time.Minute - time.Second), "0s ago": now.Add(20 * time.Second), "in 2h": now.Add(3*time.Hour - time.Second)} {
		if got := Ago(at); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
