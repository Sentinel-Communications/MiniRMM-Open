//go:build windows

package inventory

import (
	"context"
	"testing"
)

func TestWindowsInventory(t *testing.T) {
	from, sw, err := software(context.Background())
	if err != nil || from != "windows" || len(sw) == 0 {
		t.Fatalf("%s: %d programs, %v", from, len(sw), err)
	}
	seen := map[string]bool{}
	for _, s := range sw {
		if s.Name == "" || seen[s.Name+"\x00"+s.Version] {
			t.Errorf("without a name, or listed twice: %+v", s)
		}
		seen[s.Name+"\x00"+s.Version] = true
	}
	h := hardware()
	t.Logf("%d programs; %+v", len(sw), h)
	if h.CPU == "" || h.Cores == 0 || h.MemoryKB == 0 || h.Vendor == "" {
		t.Errorf("hardware: %+v", h)
	}
}
