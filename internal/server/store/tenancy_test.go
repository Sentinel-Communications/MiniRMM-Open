package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

type column struct {
	name, kind string
	must       bool // NOT NULL without a default
	key        bool
}

func columnsOf(t *testing.T, st *Store, table string) []column {
	t.Helper()
	rows, err := st.DB().Query(`SELECT name, type, "notnull" AND dflt_value IS NULL, pk > 0 FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []column
	for rows.Next() {
		var c column
		if err := rows.Scan(&c.name, &c.kind, &c.must, &c.key); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// TestEveryTableBelongs: the list says of every table whose it is. A new
// table that isn't on it would be open to all tenants.
func TestEveryTableBelongs(t *testing.T) {
	st := openTest(t)
	rows, err := st.DB().Query(`SELECT name FROM main.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var have []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		have = append(have, n)
	}
	if list := slices.Sorted(maps.Keys(tables)); !slices.Equal(have, list) {
		t.Errorf("tables in the database:\n%s\nin the list:\n%s", have, list)
	}
	for name, b := range tables {
		has := func(c string) bool {
			return slices.ContainsFunc(columnsOf(t, st, name), func(x column) bool { return x.name == c })
		}
		if has("tenant_id") != (b.kind == owned || name == "roles" || name == "setup_links" || name == "tenant_settings" || name == "cluster_tenants") {
			t.Errorf("%s: in the list as kind %d, but has a tenant_id: %t", name, b.kind, has("tenant_id"))
		}
		if b.kind == follows && (!has(b.column) || tables[b.owner].kind != owned) {
			t.Errorf("%s: can't follow %s by %s", name, b.owner, b.column)
		}
		// What follows a host must not be missed because the list says less.
		if b.kind != follows && b.kind != hidden && has("agent_id") && !has("tenant_id") {
			t.Errorf("%s is about a host, but the list says kind %d", name, b.kind)
		}
	}
}

// twoOfEverything fills every table with a row of tenant 1 and one of the
// other. It returns the other's id. IDs end in the tenant's.
func twoOfEverything(t *testing.T, st *Store) int64 {
	t.Helper()
	other, err := st.AddTenant(serverCtx, "Other")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.DB().Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, name := range []string{"settings", "releases", "images", "vulns", "users"} {
		q, args := newRow(t, st, name, 1, "")
		exec(q, args...)
	}
	defer func() {
		exec("INSERT INTO tenant_settings VALUES (1, 'alerts', 'x'), (?, 'alerts', 'x')", other)
		exec("INSERT INTO cluster_tenants VALUES (100, ?, 1)", other)
	}()
	for _, tenant := range []int64{1, other} {
		for _, name := range []string{"clusters", "agents", "runs", "devices"} {
			q, args := newRow(t, st, name, tenant, "")
			exec(q, args...)
		}
		for _, name := range slices.Sorted(maps.Keys(tables)) {
			if b := tables[name]; b.kind != owned && b.kind != follows || slices.Contains([]string{"clusters", "agents", "runs", "devices", "groups"}, name) {
				continue
			}
			q, args := newRow(t, st, name, tenant, "")
			exec(q, args...)
		}
	}
	return other
}

func ownerID(owner string, tenant int64) any {
	switch owner {
	case "groups":
		return fmt.Sprintf("(SELECT id FROM groups WHERE tenant_id = %d AND builtin = 'default')", tenant)
	case "clusters":
		return tenant * 100
	}
	return fmt.Sprintf("%s-%d", owner, tenant)
}

// newRow is a statement that adds a row of a tenant to a table, whatever
// its columns are. more makes the keys different.
func newRow(t *testing.T, st *Store, table string, tenant int64, more string) (string, []any) {
	t.Helper()
	b := tables[table]
	var names, values []string
	var args []any
	for _, c := range columnsOf(t, st, table) {
		var v any
		switch {
		case c.name == "tenant_id":
			v = tenant
		case b.kind == follows && c.name == b.column:
			v = ownerID(b.owner, tenant)
		case c.name == "run_id" && c.must:
			v = ownerID("runs", tenant)
		case c.name == "agent_id":
			v = ownerID("agents", tenant)
		case c.name == "group_id" && c.must:
			v = ownerID("groups", tenant)
		case c.name == "id" && strings.HasPrefix(c.kind, "INT"):
			v = tenant*100 + int64(len(more))
		case c.key && c.kind == "TEXT":
			v = fmt.Sprintf("%s-%d%s", table, tenant, more)
		case !c.must:
			continue
		case c.kind == "INTEGER" || c.kind == "REAL":
			v = 7 + len(more)
		default:
			v = fmt.Sprintf("%s-%d%s", c.name, tenant, more)
		}
		names = append(names, c.name)
		if s, ok := v.(string); ok && strings.HasPrefix(s, "(SELECT") {
			values = append(values, s)
			continue
		}
		values = append(values, "?")
		args = append(args, v)
	}
	return "INSERT INTO " + table + " (" + strings.Join(names, ", ") + ") VALUES (" + strings.Join(values, ", ") + ")", args
}

// theirs is the condition for a tenant's rows, asked of the real tables.
func theirs(table string, tenant int64) string {
	b := tables[table]
	if b.kind == follows {
		return fmt.Sprintf("%s IN (SELECT id FROM %s WHERE tenant_id = %d)", b.column, b.owner, tenant)
	}
	return fmt.Sprintf("tenant_id = %d", tenant)
}

// TestTenantsApart: for every table, a tenant finds its own row and not the
// other's; it can't change, delete or add one of the other's, not even when
// the statement forgets to ask.
func TestTenantsApart(t *testing.T) {
	st := openTest(t)
	other := twoOfEverything(t, st)
	count := func(ctx context.Context, q string) (n int) {
		t.Helper()
		if err := st.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		b := tables[name]
		all := count(serverCtx, "SELECT count(*) FROM "+name)
		if name == "recovery_codes" || name == "roles" || name == "sessions" || name == "setup_links" {
			if n := count(AsTenants(t.Context(), 1), "SELECT count(*) FROM "+name); n != 0 {
				t.Errorf("%s: %d rows", name, n)
			}
			continue
		}
		if all == 0 {
			t.Errorf("%s: this test has no row there", name)
		}
		if b.kind != owned && b.kind != follows {
			for _, tenant := range []int64{1, other} {
				me := AsTenants(t.Context(), tenant)
				want := map[string]int{"tenants": 1, "users": 0, "vulns": 0, "tenant_settings": 0, "cluster_tenants": 0}
				n := count(me, "SELECT count(*) FROM "+name)
				if ok, listed := want[name]; listed {
					if n != ok {
						t.Errorf("%s: tenant %d sees %d rows, not %d", name, tenant, n, ok)
					}
				} else if n != all {
					t.Errorf("%s is shared, but tenant %d sees %d of %d rows", name, tenant, n, all)
				}
				col := columnsOf(t, st, name)[1].name
				for _, q := range []string{"DELETE FROM " + name, fmt.Sprintf("UPDATE %s SET %s = %s", name, col, col)} {
					if _, err := st.db.ExecContext(me, q); !errors.Is(err, ErrNotFound) {
						t.Errorf("%s as tenant %d: %v", q, tenant, err)
					}
				}
			}
			continue
		}
		for _, x := range [][2]int64{{1, other}, {other, 1}} {
			mine, others := x[0], x[1]
			me := AsTenants(t.Context(), mine)
			own := count(serverCtx, "SELECT count(*) FROM "+name+" WHERE "+theirs(name, mine))
			if own == 0 || own == all {
				t.Errorf("%s: this test has %d rows of tenant %d, of %d", name, own, mine, all)
			}
			if n := count(me, "SELECT count(*) FROM "+name); n != own {
				t.Errorf("%s: tenant %d sees %d rows, not %d", name, mine, n, own)
			}
			if n := count(AsTenants(t.Context()), "SELECT count(*) FROM "+name); n != 0 {
				t.Errorf("%s: somebody without a tenant sees %d rows", name, n)
			}
			if n := count(AsTenants(t.Context(), mine, others), "SELECT count(*) FROM "+name); n != all {
				t.Errorf("%s: with both tenants %d rows, not %d", name, n, all)
			}
			col := columnsOf(t, st, name)[0].name
			touch := fmt.Sprintf("UPDATE %s SET %s = %s", name, col, col)
			insert, args := newRow(t, st, name, others, "x")
			for _, bad := range []struct {
				q    string
				args []any
			}{
				{touch, nil}, // forgets to ask
				{touch + " WHERE " + theirs(name, others), nil},
				{"DELETE FROM " + name, nil},
				{"DELETE FROM " + name + " WHERE " + theirs(name, others), nil},
				{insert, args},
			} {
				if _, err := st.db.ExecContext(me, bad.q, bad.args...); !errors.Is(err, ErrNotFound) {
					t.Errorf("tenant %d: %s: %v", mine, bad.q, err)
				}
			}
			// Giving one's own row away.
			to, by := "tenant_id", fmt.Sprint(others)
			if b.kind == follows {
				to, by = b.column, fmt.Sprintf("(SELECT id FROM %s WHERE %s LIMIT 1)", b.owner, theirs(b.owner, others))
			}
			if _, err := st.db.ExecContext(me, fmt.Sprintf("UPDATE %s SET %s = %s WHERE %s", name, to, by, theirs(name, mine))); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: tenant %d gave its row to tenant %d: %v", name, mine, others, err)
			}
			if _, err := st.db.ExecContext(me, touch+" WHERE "+theirs(name, mine)); err != nil {
				t.Errorf("%s: tenant %d can't change its own row: %v", name, mine, err)
			}
			if n := count(serverCtx, "SELECT count(*) FROM "+name); n != all {
				t.Errorf("%s: %d rows are left of %d", name, n, all)
			}
		}
	}
	// The limits end with the transaction, also with one that failed.
	var left int
	if err := st.DB().QueryRow(`SELECT count(*) FROM temp.may`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d tenants left in may, %v", left, err)
	}
	if _, err := st.db.ExecContext(serverCtx, `UPDATE agents SET hostname = 'x'`); err != nil {
		t.Errorf("the server can't write any more: %v", err)
	}
}

// TestDeleteAsTenant: what follows a deleted host, device, group or run goes
// too, though its owner is gone by then.
func TestDeleteAsTenant(t *testing.T) {
	st := openTest(t)
	other := twoOfEverything(t, st)
	me := AsTenants(t.Context(), other)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	host := ownerID("agents", other).(string)
	exec(`UPDATE agents SET revoked_at = 1`)
	exec(`UPDATE runs SET state = 'done'`)
	if _, err := st.DeleteAgent(me, ownerID("agents", 1).(string)); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another tenant's host: %v", err)
	}
	if _, err := st.DeleteAgent(me, host); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteDevice(me, ownerID("devices", 1).(string)); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another tenant's device: %v", err)
	}
	if err := st.DeleteDevice(me, ownerID("devices", other).(string)); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveCluster(me, 100); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing another tenant's cluster: %v", err)
	}
	if err := st.RemoveCluster(me, other*100); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(me, `DELETE FROM runs WHERE id = ?`, ownerID("runs", other)); err != nil {
		t.Fatal(err)
	}
	for name, b := range tables {
		if b.kind != follows || b.owner == "groups" {
			continue
		}
		var mine, others int
		if err := st.DB().QueryRow("SELECT count(*) FROM " + name).Scan(&others); err != nil {
			t.Fatal(err)
		}
		if err := st.db.QueryRowContext(me, "SELECT count(*) FROM "+name).Scan(&mine); err != nil {
			t.Fatal(err)
		}
		if name == "revoked_serials" {
			others-- // stays refused after its host is gone
		}
		if mine != 0 || others != 1 {
			t.Errorf("%s: %d rows of the deleted owner and %d in all are left", name, mine, others)
		}
	}
}

// TestSameNames: groups and scripts are named per tenant, hosts stay in
// groups of their own tenant, and tokens lead to theirs.
func TestSameNames(t *testing.T) {
	st := openTest(t)
	other, err := st.AddTenant(serverCtx, "Other")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddTenant(serverCtx, "other"); !errors.Is(err, ErrExists) {
		t.Errorf("a second tenant with the name: %v", err)
	}
	a, b := AsTenants(t.Context(), 1), AsTenants(t.Context(), other)
	groups := map[int64]int64{}
	for tenant, ctx := range map[int64]context.Context{1: a, other: b} {
		id, err := st.CreateGroup(ctx, "Web")
		if err != nil {
			t.Fatal(err)
		}
		groups[tenant] = id
		if _, err := st.CreateGroup(ctx, "web"); !errors.Is(err, ErrExists) {
			t.Errorf("the same name twice in tenant %d: %v", tenant, err)
		}
		if err := st.SaveScript(ctx, &Script{Name: "clean"}, "x", time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveScript(ctx, &Script{Name: "Clean"}, "x", time.Now()); !errors.Is(err, ErrDuplicate) {
			t.Errorf("the same script twice in tenant %d: %v", tenant, err)
		}
	}
	if _, err := st.CreateGroup(serverCtx, "Whose"); !errors.Is(err, ErrWhichTenant) {
		t.Errorf("a group of nobody: %v", err)
	}
	addHostOf(t, st, 1, "h")
	if err := st.SetAgentGroup(serverCtx, "h", groups[other]); err == nil {
		t.Error("the server moved a host into another tenant's group")
	}
	if err := st.SetAgentGroup(a, "h", groups[1]); err != nil {
		t.Error(err)
	}
	if err := st.SetAgentGroup(b, "h", groups[other]); !errors.Is(err, ErrNotFound) {
		t.Errorf("another tenant's host moved: %v", err)
	}
	if _, _, err := st.CreateEnrollToken(b, "x", groups[1], 1, time.Hour, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a token for another tenant's group: %v", err)
	}
	// A token of the other tenant, with and without a group.
	for group, name := range map[int64]string{0: "Default", groups[other]: "Web"} {
		secret, _, err := st.CreateEnrollToken(b, "x", group, 1, time.Hour, "x")
		if err != nil {
			t.Fatal(err)
		}
		tenant, gid, err := st.ConsumeEnrollToken(serverCtx, secret)
		if err != nil || tenant != other || gid != group {
			t.Fatalf("token for tenant %d, group %d: %v", tenant, gid, err)
		}
		id, _, err := st.EnrollAgent(serverCtx, Enrollment{Tenant: tenant, GroupID: gid, TokenHash: HashSecret("t")}, func(string) (string, time.Time, error) { return "s" + name, time.Now(), nil })
		if err != nil {
			t.Fatal(err)
		}
		if h, err := st.GetAgent(b, id); err != nil || h.GroupName != name {
			t.Errorf("enrolled into %+v, %v", h, err)
		}
		if _, err := st.GetAgent(a, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("tenant 1 sees the new host: %v", err)
		}
		// Enrolled again with a token of the first tenant, it is a new host
		// there; with one of its own it stays the same.
		again, kept, err := st.EnrollAgent(serverCtx, Enrollment{Tenant: 1, RequestedID: id, OldToken: "t", TokenHash: HashSecret("u")}, func(string) (string, time.Time, error) { return "n" + name, time.Now(), nil })
		if err != nil || kept || again == id {
			t.Errorf("another tenant's token took over a host: %v, %v", kept, err)
		}
		if again, kept, err = st.EnrollAgent(serverCtx, Enrollment{Tenant: other, RequestedID: id, OldToken: "t", TokenHash: HashSecret("t")}, func(string) (string, time.Time, error) { return "m" + name, time.Now(), nil }); err != nil || !kept || again != id {
			t.Errorf("enrolled again: %v, %v", kept, err)
		}
	}
	if err := st.DeleteGroup(b, groups[1]); !errors.Is(err, ErrNotFound) {
		t.Errorf("another tenant's group deleted: %v", err)
	}
	if err := st.DeleteGroup(b, groups[other]); err != nil {
		t.Fatal(err)
	}
	l, err := st.ListAgents(b)
	if err != nil || len(l) != 2 {
		t.Fatalf("%d hosts, %v", len(l), err)
	}
	for _, h := range l {
		if g, err := st.GetGroup(b, h.GroupID); err != nil || g.Builtin != "default" {
			t.Errorf("after deleting its group, a host is in %+v, %v", g, err)
		}
	}
	// A deleted group's number isn't used again.
	if id, err := st.CreateGroup(b, "Next"); err != nil || id <= groups[other] || id <= groups[1] {
		t.Errorf("the next group got number %d, %v", id, err)
	}
}

// TestForNobody: a call that doesn't say for whom it is fails.
func TestForNobody(t *testing.T) {
	st := openTest(t)
	old := OnNobody
	defer func() { OnNobody = old }()
	n := 0
	OnNobody = func() { n++ }
	if _, err := st.ListAgents(t.Context()); !errors.Is(err, ErrNobody) {
		t.Errorf("reading: %v", err)
	}
	if _, err := st.GetAgent(t.Context(), "x"); !errors.Is(err, ErrNobody) {
		t.Errorf("reading one: %v", err)
	}
	if err := st.SetSetting(t.Context(), "a", "b"); !errors.Is(err, ErrNobody) {
		t.Errorf("writing: %v", err)
	}
	if err := st.Audit(t.Context(), "a", "b", "", "", ""); !errors.Is(err, ErrNobody) {
		t.Errorf("audit: %v", err)
	}
	if err := st.CreateUser(t.Context(), "a", "b"); !errors.Is(err, ErrNobody) {
		t.Errorf("a transaction: %v", err)
	}
	if n < 5 {
		t.Errorf("reported %d times", n)
	}
	if err := st.ForServer().SetSetting(t.Context(), "a", "b"); err != nil {
		t.Errorf("the command line: %v", err)
	}
}

// TestAuditTenant: whose an audit entry is.
func TestAuditTenant(t *testing.T) {
	st := openTest(t)
	addHost(t, st, "h")
	put := func(ctx context.Context, action, target string) {
		t.Helper()
		if err := st.Audit(ctx, "x", action, target, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	sees := func(tenant int64, want ...string) {
		t.Helper()
		l, err := st.ListAudit(AsTenants(t.Context(), tenant), "", 100)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range l {
			got = append(got, e.Action)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("tenant %d sees %v, not %v", tenant, got, want)
		}
	}
	put(serverCtx, "login", "")
	put(serverCtx, "server.upgrade.request", "")
	put(serverCtx, "settings.alerts", "")
	put(serverCtx, "group.create", "")
	put(serverCtx, "job.queue", "h")
	sees(1, "group.create", "job.queue") // with one tenant, all but the server's own
	other, err := st.AddTenant(serverCtx, "Other")
	if err != nil {
		t.Fatal(err)
	}
	addHostOf(t, st, other, "o")
	put(serverCtx, "group.delete", "") // whose? the server's, to be safe
	put(serverCtx, "job.cancel", "o")
	put(AsTenants(t.Context(), other), "policy.save", "")
	put(AsTenants(t.Context(), other), "login.fail", "")
	put(AsTenants(t.Context(), 1, other), "run.stop", "") // never lost
	sees(1, "group.create", "job.queue")
	sees(other, "job.cancel", "policy.save")
	if l, _ := st.ListAudit(serverCtx, "", 100); len(l) != 10 {
		t.Errorf("the server has %d entries, not 10", len(l))
	}
}

// inTransactions are the functions that read inside a writing transaction,
// where the real tables are read, and what keeps other tenants' things from
// showing there.
var inTransactions = map[string]string{
	"agents.go EnrollAgent":       "agents only",
	"agents.go DeleteAgent":       "asks by tenant first (mine)",
	"agents.go RevokeAgent":       "asks by tenant first (mine)",
	"clusters.go RemoveCluster":   "asks by tenant first (mine)",
	"clusters.go SortNodes":       "the server only",
	"inventory.go SaveInventory":  "agents only",
	"inventory.go saveSoftwareTx": "agents only",
	"policies.go DeleteGroup":     "asks by tenant first (GetGroup)",
	"scans.go SaveScan":           "agents only",
	"users.go userID":             "own account, or a server admin",
	"store.go migrateOnce":        "before anybody can log in",
	"tenants.go DeleteTenant":     "the server only (serverOnly)",
	"tenants.go MoveAgent":        "the server only (serverOnly)",
	"tenants.go moveVulnsTx":      "the server only (serverOnly)",
	"users.go otherAdminsTx":      "a server admin",
	"users.go CompleteSetupLink":  "nobody is logged in",
	"vulns.go SaveHostVulns":      "the server only",
	"vulns.go dropHostVulnsTx":    "after its callers' check",
}

// TestReadsInTransactions keeps that list complete, and the real tables'
// names out of the other statements.
func TestReadsInTransactions(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	pages, err := filepath.Glob("../httpd/*.go")
	if err != nil || len(pages) == 0 {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?m)^func (?:\([^)]*\) )?(\w+)`)
	read := regexp.MustCompile(`\btx\.(?:Tx\.)?Query(?:Row)?Context\(`)
	seen := map[string]bool{}
	for _, f := range append(files, pages...) {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if f != "tenancy.go" && f != "handle.go" && regexp.MustCompile(`\b(main|temp)\.\w+ `).MatchString(s) {
			t.Errorf("%s names a real table: %q", f, regexp.MustCompile(`\b(main|temp)\.\w+ `).FindString(s))
		}
		if f == "handle.go" {
			continue
		}
		at := fn.FindAllStringSubmatchIndex(s, -1)
		for _, r := range read.FindAllStringIndex(s, -1) {
			name := ""
			for _, m := range at {
				if m[0] < r[0] {
					name = s[m[2]:m[3]]
				}
			}
			name = filepath.Base(f) + " " + name
			seen[name] = true
			if inTransactions[name] == "" {
				t.Errorf("%s reads inside a writing transaction and isn't on the list", name)
			}
		}
	}
	for name := range inTransactions {
		if !seen[name] {
			t.Errorf("%s is on the list, but doesn't read there", name)
		}
	}
}

// TestMigration24 upgrades a database without tenants: everything becomes
// the first one's, but for what is about the server itself.
func TestMigration24(t *testing.T) {
	exec, reopen := oldDatabase(t, 23)
	exec(`INSERT INTO users (username, password_hash, created_at) VALUES ('ann', 'x', 1), ('bea', 'x', 1)`)
	exec(`INSERT INTO groups (id, name, created_at) VALUES (5, 'Web', 1)`)
	exec(`INSERT INTO settings (key, value) VALUES ('groups.last_id', '9')`) // 9 was deleted
	// Not in the order of their IDs: lists show them as they were added.
	exec(`INSERT INTO agents (id, hostname, group_id, token_hash, last_seen, enrolled_at, created_at, patch_order, revoked_at) VALUES ('z', 'z', 5, 'x', 3, 1, 1, 2, NULL), ('a', 'a', (SELECT id FROM groups WHERE builtin = 'default'), 'y', 4, 1, 1, 5, NULL)`)
	exec(`INSERT INTO policies (group_id, updated_at) VALUES (5, 1)`)
	exec(`INSERT INTO jobs (id, agent_id, type, status, created_by, created_at) VALUES ('j', 'z', 'scan', 'done', 'ann', 1)`)
	exec(`INSERT INTO enroll_tokens (token_hash, label, group_id, uses_left, expires_at, created_by, created_at) VALUES ('h', 'l', 5, 3, 99, 'ann', 1), ('i', 'm', NULL, NULL, 99, 'ann', 1)`)
	exec(`INSERT INTO scripts (name, lang, body, timeout_sec, created_by, created_at, updated_by, updated_at) VALUES ('clean', 'sh', 'x', 60, 'ann', 1, 'ann', 2)`)
	exec(`INSERT INTO devices (id, name, address, kind, config, created_at) VALUES ('d', 'd', '192.0.2.1', 'other', '{"interval_sec":60}', 0)`)
	exec(`INSERT INTO runs (id, kind, group_id, group_name, policy, state, trigger, created_by, started_at, window_end) VALUES ('p', 'patch', 5, 'Web', '{}', 'done', 'x', 'ann', 1, 2), ('r', 'rollout', NULL, '', '{}', 'done', 'x', 'ann', 1, 2)`)
	exec(`INSERT INTO run_hosts (run_id, agent_id, state, updated_at) VALUES ('p', 'z', 'done', 1), ('r', 'z', 'done', 1)`)
	alert := func(typ, key string) {
		exec(`INSERT INTO alerts (type, key, title, body, priority, state, created_at, updated_at, due_at) VALUES (?, ?, 't', 'b', 'high', 'sent', 1, 1, 1)`, typ, key)
	}
	alert("offline", "offline:z")
	alert("backup-failed", "backup")
	alert("admin-change", "1")
	exec(`INSERT INTO alert_state (key, value, since) VALUES ('offline:z', '1', 1), ('backup', '1', 1)`)
	for _, a := range []string{"login", "user.delete", "session.codes-locked", "updates.policy", "settings.alerts", "backup", "job.queue", "group.create", "cluster.add"} {
		exec(`INSERT INTO audit (at, actor, action) VALUES (1, 'ann', ?)`, a)
	}
	exec(`INSERT INTO vulns (cve, severity, cvss, summary, exploited, exploit_name, exploit_from, sources, hosts, todo, fix, restart, pro, none)
		VALUES ('CVE-1', 'high', '', 's', 1, 'n', 'f', 'openssl', 1, 1, 1, 0, 0, 0), ('CVE-2', 'low', '', 's', 0, '', '', '', 0, 0, 0, 0, 0, 0)`)
	exec(`INSERT INTO vulns_told (cve, at) VALUES ('CVE-1', 7)`)
	st := reopen()

	var bad int
	if err := st.DB().QueryRow(`SELECT count(*) FROM pragma_foreign_key_check`).Scan(&bad); err != nil || bad != 0 {
		t.Errorf("%d broken references, %v", bad, err)
	}
	me := AsTenants(t.Context(), 1)
	one := func(q string) (n int) {
		t.Helper()
		if err := st.db.QueryRowContext(me, q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM tenants WHERE id = 1 AND name = 'Default'`: 1,
		`SELECT count(*) FROM groups`:                                    3,
		`SELECT count(*) FROM agents`:                                    2,
		`SELECT count(*) FROM jobs`:                                      1,
		`SELECT count(*) FROM policies WHERE group_id = 5`:               1,
		`SELECT count(*) FROM enroll_tokens`:                             2,
		`SELECT count(*) FROM scripts`:                                   1,
		`SELECT count(*) FROM devices`:                                   1,
		`SELECT count(*) FROM runs`:                                      1, // not the rollout
		`SELECT count(*) FROM alerts`:                                    1,
		`SELECT count(*) FROM alert_state`:                               1,
		`SELECT count(*) FROM audit`:                                     3,
		`SELECT count(*) FROM vulns`:                                     1,
		`SELECT count(*) FROM vulns_told WHERE at = 7`:                   1,
		`SELECT count(*) FROM settings WHERE key = 'groups.last_id'`:     0,
		`SELECT patch_order FROM agents WHERE id = 'z'`:                  2,
		`SELECT uses_left FROM enroll_tokens WHERE id = 1`:               3,
		`SELECT timeout_sec FROM scripts`:                                60,
		`SELECT rowid FROM agents WHERE id = 'a'`:                        2,
	} {
		if n := one(q); n != want {
			t.Errorf("%s: %d, not %d", q, n, want)
		}
	}
	for table, want := range map[string]int{"runs": 2, "alerts": 3, "alert_state": 2, "audit": 9} {
		var n int
		if err := st.DB().QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d rows, not %d, %v", table, n, want, err)
		}
	}
	if c, err := st.CountVulns(serverCtx); err != nil || c != (VulnCounts{Fix: 1, Exploited: 1}) {
		t.Errorf("vulnerabilities: %+v, %v", c, err)
	}
	if id, err := st.CreateGroup(me, "New"); err != nil || id != 10 {
		t.Errorf("the next group is %d, not 10, %v", id, err)
	}
	// Whoever could do everything still can.
	rows, err := st.DB().Query(`SELECT username, role, tenant_id IS NULL FROM users JOIN roles ON user_id = users.id ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var u, r string
		var all bool
		if err := rows.Scan(&u, &r, &all); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprint(u, " ", r, " ", all))
	}
	if !slices.Equal(got, []string{"ann admin true", "bea admin true"}) {
		t.Errorf("roles: %q", got)
	}
}

// TestLimitedInUse: many at once, as different tenants and as the server.
func TestLimitedInUse(t *testing.T) {
	st := openTest(t)
	other, err := st.AddTenant(serverCtx, "Other")
	if err != nil {
		t.Fatal(err)
	}
	of := map[int64]string{1: "a", other: "b"}
	for tenant, id := range of {
		addHostOf(t, st, tenant, id)
	}
	errs := make(chan error, 100)
	for tenant, id := range of {
		me := AsTenants(t.Context(), tenant)
		for range 3 {
			go func() {
				for i := range 60 {
					l, err := st.ListAgents(me)
					if err != nil || len(l) != 1 || l[0].ID != id {
						errs <- fmt.Errorf("tenant %d sees %d hosts, %v", tenant, len(l), err)
						return
					}
					if err := st.SetPatchOrder(me, id, 1+i%9); err != nil {
						errs <- err
						return
					}
					if err := st.SetPatchOrder(me, of[tenant%2+1], 5); !errors.Is(err, ErrNotFound) {
						errs <- fmt.Errorf("tenant %d changed another's host: %v", tenant, err)
						return
					}
					if err := st.SetPatchOrder(serverCtx, of[1], 5); err != nil {
						errs <- err
						return
					}
				}
				errs <- nil
			}()
		}
	}
	for range 6 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// TestMigration25: admins stay admins without extras, and open links for new
// accounts still make one.
func TestMigration25(t *testing.T) {
	exec, reopen := oldDatabase(t, 24)
	exec(`INSERT INTO users (id, username, password_hash, created_at) VALUES (1, 'ann', 'x', 1)`)
	exec(`INSERT INTO roles (user_id, tenant_id, role) VALUES (1, NULL, 'admin')`)
	far := time.Now().Add(time.Hour).Unix()
	for i, p := range []string{SetupFirstAdmin, SetupNewUser, SetupReset} {
		exec(`INSERT INTO setup_links (token_hash, username, purpose, created_by, created_at, expires_at) VALUES (?, ?, ?, 'ann', 1, ?)`, HashSecret(p), []string{"", "bea", "ann"}[i], p, far)
	}
	st := reopen()
	ctx := AsServer(t.Context())
	admin := []Role{{Name: RoleAdmin}}
	if u, err := st.GetUserRoles(ctx, "ann"); err != nil || !slices.Equal(u.Roles, admin) {
		t.Errorf("ann: %+v, %v", u, err)
	}
	for p, want := range map[string]string{SetupFirstAdmin: RoleAdmin, SetupNewUser: RoleAdmin, SetupReset: ""} {
		if l, err := st.GetSetupLink(ctx, p); err != nil || l.Role.Name != want {
			t.Errorf("%s: %+v, %v", p, l, err)
		}
	}
	if _, err := st.CompleteSetupLink(ctx, SetupNewUser, "", "x"); err != nil {
		t.Fatal(err)
	}
	if u, err := st.GetUserRoles(ctx, "bea"); err != nil || !slices.Equal(u.Roles, admin) {
		t.Errorf("bea: %+v, %v", u, err)
	}
}

// TestSetRole: which roles there are, and who can't lose theirs.
func TestSetRole(t *testing.T) {
	st := openTest(t)
	ctx := AsServer(t.Context())
	for _, n := range []string{"ann", "bea"} {
		if err := st.CreateUser(ctx, n, "x"); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []Role{
		{}, {Name: "owner", Tenant: 1}, {Name: RoleAdmin, Tenant: 1}, {Name: RoleAdmin, Console: true},
		{Name: RoleViewer, Scripts: true}, {Name: RoleViewer, Tenant: 1, Scripts: true}, {Name: RoleViewer, Tenant: 1, Console: true},
	} {
		if err := st.SetRole(ctx, "bea", x); !errors.Is(err, ErrRole) {
			t.Errorf("%+v: %v", x, err)
		}
		if _, err := st.CreateSetupLink(ctx, "new", SetupNewUser, x, "ann", time.Hour); !errors.Is(err, ErrRole) {
			t.Errorf("a link for %+v: %v", x, err)
		}
	}
	if err := st.SetRole(ctx, "bea", Role{Name: RoleViewer, Tenant: 99}); err == nil {
		t.Error("a role at a tenant that isn't there")
	}
	if err := st.SetRole(ctx, "nobody", Role{Name: RoleAdmin}); !errors.Is(err, ErrNotFound) {
		t.Errorf("nobody: %v", err)
	}
	want := Role{Name: RoleTechnician, Tenant: 1, Console: true}
	if err := st.SetRole(ctx, "bea", want); err != nil {
		t.Fatal(err)
	}
	if u, err := st.GetUserRoles(ctx, "bea"); err != nil || !slices.Equal(u.Roles, []Role{want}) {
		t.Errorf("%+v, %v", u, err)
	}
	// One at every tenant counts where there is no other, also at a tenant
	// that is added later.
	all, there := Role{Name: RoleViewer}, Role{Name: RoleManager, Tenant: 1, Scripts: true}
	for _, x := range []Role{all, there} {
		if err := st.SetRole(ctx, "bea", x); err != nil {
			t.Fatal(err)
		}
	}
	acme, err := st.AddTenant(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	roles := func() []Role {
		t.Helper()
		u, err := st.GetUserRoles(ctx, "bea")
		if err != nil {
			t.Fatal(err)
		}
		id, ss, err := st.CreateSession(ctx, u.ID, "", time.Hour, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteSession(ctx, id); err != nil {
			t.Fatal(err)
		}
		return ss.Roles
	}
	if got := roles(); !slices.Equal(got, []Role{there, {Name: RoleViewer, Tenant: acme}}) {
		t.Errorf("in a session: %+v", got)
	}
	if err := st.DropRole(ctx, "bea", 1); err != nil {
		t.Fatal(err)
	}
	if got := roles(); !slices.Equal(got, []Role{{Name: RoleViewer, Tenant: 1}, {Name: RoleViewer, Tenant: acme}}) {
		t.Errorf("without the one at a tenant: %+v", got)
	}
	if err := st.DropRole(ctx, "bea", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("dropping none: %v", err)
	}
	if err := st.DropRole(ctx, "ann", 0); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("dropping the last admin: %v", err)
	}
	// A server admin has no other role.
	for _, x := range []Role{{Name: RoleAdmin}, want} {
		if err := st.SetRole(ctx, "bea", x); err != nil {
			t.Fatal(err)
		}
		if got := roles(); !slices.Equal(got, []Role{x}) {
			t.Errorf("%+v: %+v", x, got)
		}
	}
	// Ann is the last server admin now, though there is another user.
	if err := st.SetRole(ctx, "ann", want); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("the last admin: %v", err)
	}
	if err := st.DeleteUser(ctx, "ann"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("deleting the last admin: %v", err)
	}
	if err := st.SetRole(ctx, "ann", Role{Name: RoleAdmin}); err != nil {
		t.Errorf("staying one: %v", err)
	}
	if err := st.DeleteUser(ctx, "bea"); err != nil {
		t.Error(err)
	}
}
