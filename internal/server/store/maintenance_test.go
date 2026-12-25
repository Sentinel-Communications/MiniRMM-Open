package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceStore(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	once := &Maintenance{Name: "Switch", Scope: Scope{Groups: []int64{1}, Hosts: []string{"h"}, Devices: []string{"d"}},
		Start: now, End: now.Add(time.Hour), CreatedBy: "admin", CreatedAt: now}
	weekly := &Maintenance{Name: "Sundays", Scope: Scope{All: true}, Days: 1, StartTime: "03:00", Minutes: 90, TimeZone: "Europe/Berlin", CreatedBy: "admin", CreatedAt: now}
	for _, m := range []*Maintenance{once, weekly} {
		if err := st.SaveMaintenance(ctx, m); err != nil || m.ID == 0 {
			t.Fatal(m.ID, err)
		}
		if got, err := st.GetMaintenance(ctx, m.ID); err != nil || !reflect.DeepEqual(got, m) {
			t.Errorf("got %+v, saved %+v, %v", got, m, err)
		}
	}
	weekly.SkipUntil, weekly.Name = now.Add(time.Hour), "Every Sunday"
	if err := st.SaveMaintenance(ctx, weekly); err != nil {
		t.Fatal(err)
	}
	// Only what was once and is long over goes.
	if err := st.PruneMaintenance(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if l, err := st.ListMaintenance(ctx); err != nil || len(l) != 2 || !reflect.DeepEqual(l[1], weekly) {
		t.Fatalf("%+v %v", l, err)
	}
	if err := st.PruneMaintenance(ctx, now.Add(time.Hour+time.Second)); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListMaintenance(ctx); len(l) != 1 || l[0].ID != weekly.ID {
		t.Fatalf("%+v", l)
	}
	if err := st.SaveMaintenance(ctx, once); !errors.Is(err, ErrNotFound) {
		t.Errorf("saving a deleted one: %v", err)
	}
	if err := st.DeleteMaintenance(ctx, weekly.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteMaintenance(ctx, weekly.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice: %v", err)
	}
}

// A new group never gets the number of a deleted one: alert rules,
// maintenance times and devices may still name it.
func TestGroupNumbers(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	add := func(name string) int64 {
		id, err := st.CreateGroup(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := add("a"), add("b")
	for _, id := range []int64{b, a} {
		if err := st.DeleteGroup(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	c := add("c")
	if c != b+1 {
		t.Errorf("groups %d and %d, then %d", a, b, c)
	}
	if d := add("d"); d != c+1 {
		t.Errorf("then %d", d)
	}
}

func TestLastBackups(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	if b, err := st.LastBackups(ctx); err != nil || b != (Backups{}) {
		t.Fatalf("none: %+v %v", b, err)
	}
	add := func(at int64, action, detail string) {
		if _, err := st.DB().Exec(`INSERT INTO audit (at, actor, action, target, detail, ip) VALUES (?, 'cli', ?, '', ?, '')`, at, action, detail); err != nil {
			t.Fatal(err)
		}
	}
	add(100, "backup.failed", "disk full")
	if b, err := st.LastBackups(ctx); err != nil || b != (Backups{Last: time.Unix(100, 0), Failed: true, Error: "disk full"}) {
		t.Errorf("only a failed one: %+v %v", b, err)
	}
	add(200, "backup", "path=x")
	add(210, "login", "")
	if b, err := st.LastBackups(ctx); err != nil || b != (Backups{Last: time.Unix(200, 0), Good: time.Unix(200, 0)}) {
		t.Errorf("a good one: %+v %v", b, err)
	}
	add(300, "backup.failed", "no space")
	if b, err := st.LastBackups(ctx); err != nil || b != (Backups{Last: time.Unix(300, 0), Failed: true, Error: "no space", Good: time.Unix(200, 0)}) {
		t.Errorf("failed again: %+v %v", b, err)
	}
	// Among a long history they are found by their index.
	for _, more := range []string{"", ` AND action = 'backup'`} {
		var a, b, c int
		var plan string
		if err := st.DB().QueryRow(`EXPLAIN QUERY PLAN SELECT at, action, detail FROM audit WHERE action IN ('backup', 'backup.failed')`+more+
			` ORDER BY id DESC LIMIT 1`).Scan(&a, &b, &c, &plan); err != nil || !strings.Contains(plan, "audit_backup") {
			t.Errorf("%s: %q %v", more, plan, err)
		}
	}
}
