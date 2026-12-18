package pvenode_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode/pvesim"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Audit (milestone 10): names from the server must not change pvesh API
// paths or be read as options.
func TestServerNamesChecked(t *testing.T) {
	for name, want := range map[string]bool{
		"minirmm-20261212-0300":   true,
		"minirmm-20261212-0300-2": true,
		"minirmm-":                false,
		"other":                   false,
		"minirmm-x/../../../../nodes/pve1/qemu/100": false,
		"minirmm-a b": false,
		"minirmm-123456789012345678901234567890123": false,
	} {
		if pvenode.ValidSnapName(name) != want {
			t.Errorf("ValidSnapName(%q) = %v", name, !want)
		}
	}
	for name, want := range map[string]bool{
		"pve1": true, "pve-a": true, "--force": false, "a/../b": false, "-x": false, "": false,
	} {
		if pvenode.ValidNodeName(name) != want {
			t.Errorf("ValidNodeName(%q) = %v", name, !want)
		}
	}
	// Refused before pvesh runs (Env has no Run: calling it would panic).
	var e pvenode.Env
	ctx := context.Background()
	if err := e.DeleteSnapshot(ctx, 100, "minirmm-x/../../../../access/users/root@pam", io.Discard); err == nil {
		t.Error("DeleteSnapshot accepted a path in the name")
	}
	if err := e.Snapshot(ctx, 100, "minirmm-x/..", "", io.Discard); err == nil {
		t.Error("Snapshot accepted a path in the name")
	}
}

func TestMoveRefusesBadTarget(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Node: "pve1"})
	err := c.Env("pve1").Move(context.Background(), api.PVEMove{VMID: 100, Action: "migrate", Target: "--force"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not a node name") {
		t.Fatalf("migrate to an option-like target: %v", err)
	}
	if err := c.Env("pve1").Move(context.Background(), api.PVEMove{VMID: 100, Action: "migrate", Target: "pve2"}, io.Discard); err != nil {
		t.Fatalf("normal migrate: %v", err)
	}
}
