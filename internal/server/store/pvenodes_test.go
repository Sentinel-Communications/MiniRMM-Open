package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Node agents come by node name, and know in which order they were
// confirmed; confirming one again doesn't change that.
func TestNodeAgentOrder(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	var ids []string
	for _, node := range []string{"zeta", "beta", "alpha"} {
		id := enrollTest(t, st, node)
		f := liveFacts(node, 1, 1)
		f.Role, f.MachineID = api.RolePVENode, "machine-"+node
		if err := st.RecordCheckin(ctx, id, f, "192.0.2.1", "lan"); err != nil {
			t.Fatal(err)
		}
		if err := st.Flush(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveNodeFacts(ctx, id, &api.PVEFacts{Node: node}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	confirm := func(id string, at int64) {
		t.Helper()
		if err := st.ConfirmNodeAgent(ctx, id); err != nil {
			t.Fatal(err)
		}
		if at > 0 {
			if _, err := st.db.ExecContext(ctx, `UPDATE agents SET pve_confirmed_at = ? WHERE id = ?`, at, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	confirm(ids[2], 1000)
	confirm(ids[0], 2000)
	confirm(ids[1], 2000) // the same second: the one enrolled first
	confirm(ids[2], 0)    // again
	l, err := st.ListNodeFacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, n := range l {
		got += n.Node + string(rune('0'+n.Seq)) + " " + n.MachineID + ", "
	}
	if want := "alpha0 machine-alpha, beta2 machine-beta, zeta1 machine-zeta, "; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}

// Retention looks at every host's own snapshots, and a deleted one isn't
// listed again, whatever it was taken for.
func TestSnapshotsBefore(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	a, gone := enrollTest(t, st, "a"), enrollTest(t, st, "gone")
	now := time.Now()
	for i, sn := range []*Snapshot{
		{AgentID: a, Kind: "snapshot", Name: "due", State: SnapOK, CreatedAt: now.Add(-48 * time.Hour)},
		{AgentID: a, Kind: "snapshot", Name: "new", State: SnapOK, CreatedAt: now},
		{AgentID: a, Kind: "snapshot", Name: "failed", State: SnapFailed, CreatedAt: now.Add(-48 * time.Hour)},
		{AgentID: a, Kind: "snapshot", Name: "deleted", State: SnapOK, CreatedAt: now.Add(-48 * time.Hour)},
		{AgentID: a, Kind: "relup", Name: "upgrade", State: SnapOK, CreatedAt: now.Add(-48 * time.Hour)},
		{AgentID: a, Kind: "vzdump", Name: "backup", State: SnapOK, CreatedAt: now.Add(-48 * time.Hour)},
		{AgentID: gone, Kind: "snapshot", Name: "of a revoked host", State: SnapOK, CreatedAt: now.Add(-48 * time.Hour)},
	} {
		sn.VMID = 100 + i
		if err := st.AddSnapshot(ctx, sn); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RevokeAgent(ctx, gone); err != nil {
		t.Fatal(err)
	}
	for vmid, name := range map[int]string{103: "deleted", 104: "upgrade", 105: "backup"} {
		if err := st.MarkSnapshotDeleted(ctx, vmid, name); err != nil {
			t.Fatal(err)
		}
	}
	names := func(l []*Snapshot, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, sn := range l {
			out = append(out, sn.Name+" "+sn.State)
		}
		return strings.Join(out, ", ")
	}
	if got := names(st.SnapshotsBefore(ctx, now.Add(-24*time.Hour))); got != "due ok" {
		t.Errorf("due: %s", got)
	}
	if got, want := names(st.ListSnapshots(ctx, a, 10)), "backup ok, upgrade deleted, deleted deleted, failed failed, new ok, due ok"; got != want {
		t.Errorf("of the host: %s, want %s", got, want)
	}
}
