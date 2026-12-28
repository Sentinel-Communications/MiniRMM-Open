package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Every host, device, group, script and alert belongs to a tenant. Who may
// see what isn't checked page by page: one forgotten check would show one
// customer's machines to another. It is checked here, where all of them
// pass through:
//
//   - Every call says for whom it is, with its context: AsServer or
//     AsTenants. One that says neither is an error.
//   - AsTenants reads through connections on which the names of the tables
//     are views with only the rows of these tenants (views). Whatever a
//     statement asks for, it finds nothing else.
//   - AsTenants writes in a transaction that names its tenants in the table
//     may. Triggers on the writing connection refuse every row that belongs
//     to another tenant or would end up there (triggers).
//
// Reads inside a writing transaction see the real tables; tenancy_test.go
// has a list of them.

// access says for whom the database is read and written.
type access struct {
	all     bool
	tenants []int64 // sorted, each once
}

type accessKey struct{}

// ErrNobody: the caller didn't say for whom. That is a mistake in the code.
var ErrNobody = errors.New("store: the call doesn't say for whom it is")

// OnNobody is called then: not every caller looks at the error. (Tests
// change it.)
var OnNobody = func() { slog.Error(ErrNobody.Error(), "stack", string(debug.Stack())) }

// ErrWhichTenant: something new needs a tenant, and there are several.
var ErrWhichTenant = errors.New("store: which tenant?")

// AsServer returns a context for the server's own work: it sees and changes
// everything.
func AsServer(ctx context.Context) context.Context {
	return context.WithValue(ctx, accessKey{}, access{all: true})
}

// AsTenants returns a context that sees and changes only what belongs to
// these tenants; without any, nothing at all.
func AsTenants(ctx context.Context, ids ...int64) context.Context {
	l := slices.Clone(ids)
	slices.Sort(l)
	return context.WithValue(ctx, accessKey{}, access{tenants: slices.Compact(l)})
}

// Everything reports whether ctx isn't limited to some tenants.
func Everything(ctx context.Context) bool {
	a, ok := ctx.Value(accessKey{}).(access)
	return ok && a.all
}

// ForServer returns the same store for a program that has no logins, such
// as the command line: what doesn't say for whom it is, is the server's.
func (s *Store) ForServer() *Store {
	return &Store{db: &handle{files: s.db.files, server: true}, live: s.live}
}

func (h *handle) access(ctx context.Context) (access, error) {
	a, ok := ctx.Value(accessKey{}).(access)
	if !ok && !h.server {
		OnNobody()
		return a, ErrNobody
	}
	return access{all: a.all || !ok, tenants: a.tenants}, nil
}

// list is the tenants for a statement; it has nothing but numbers.
func (a access) list() string {
	s := make([]string, len(a.tenants))
	for i, id := range a.tenants {
		s[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(s, ",")
}

// newFor is the tenant of something new: the login's, or the only one there
// is.
func (s *Store) newFor(ctx context.Context) (int64, error) {
	a, err := s.db.access(ctx)
	if err != nil {
		return 0, err
	}
	ids := a.tenants
	if a.all {
		if ids, err = s.tenantIDs(ctx); err != nil {
			return 0, err
		}
	}
	if len(ids) != 1 {
		return 0, ErrWhichTenant
	}
	return ids[0], nil
}

// mine says ErrNotFound for something of another tenant (or of nobody), if
// ctx is limited to some. For functions that read inside a writing
// transaction, where the real tables are.
func (s *Store) mine(ctx context.Context, table string, id any) error {
	a, err := s.db.access(ctx)
	if err != nil || a.all {
		return err
	}
	var is bool
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+table+" WHERE id = ?)", id).Scan(&is)
	if err == nil && !is {
		err = ErrNotFound
	}
	return err
}

// OnlyTenant is the tenant if there is only one, else 0.
func (s *Store) OnlyTenant(ctx context.Context) int64 {
	id, _ := s.newFor(ctx)
	return id
}

func (s *Store) tenantIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// belongs says to which tenant a table's rows belong.
type belongs struct {
	kind   int
	column string // follows: points to the owner's id
	owner  string // follows: the table
	seen   string // shared: the condition for the rows a tenant sees; "": all. %s: its tenants
}

const (
	owned   = iota + 1 // has a tenant_id; NULL: the server's own, no tenant sees it
	follows            // belongs to the tenant of the row it points to
	shared             // tenants read it, the server writes it
	hidden             // tenants neither read nor write it
)

var ofHost = belongs{kind: follows, column: "agent_id", owner: "agents"}

// tables lists every table. One that isn't here would be open to every
// tenant; TestEveryTableBelongs notices.
var tables = map[string]belongs{
	"agents":           {kind: owned},
	"alert_state":      {kind: owned},
	"alerts":           {kind: owned},
	"audit":            {kind: owned},
	"clusters":         {kind: owned},
	"console_sessions": {kind: owned},
	"devices":          {kind: owned},
	"enroll_tokens":    {kind: owned},
	"groups":           {kind: owned},
	"maintenance":      {kind: owned},
	"runs":             {kind: owned},
	"script_runs":      {kind: owned},
	"scripts":          {kind: owned},
	"vuln_counts":      {kind: owned},
	"vulns_told":       {kind: owned},

	"agent_health":     ofHost,
	"agent_metrics":    ofHost,
	"approvals":        ofHost,
	"containers":       ofHost,
	"facts":            ofHost,
	"host_vulns":       ofHost,
	"inventory":        ofHost,
	"jobs":             ofHost,
	"packages":         ofHost,
	"pve_nodes":        ofHost,
	"release_upgrades": ofHost,
	"revoked_serials":  ofHost, // a deleted host's stay, nobody's
	"run_hosts":        ofHost, // not their run: a rollout has hosts of every tenant
	"scans":            ofHost,
	"snapshots":        ofHost,
	"software":         ofHost,
	"vuln_hosts":       ofHost,

	"device_metrics": {kind: follows, column: "device_id", owner: "devices"},
	"policies":       {kind: follows, column: "group_id", owner: "groups"},
	"pve_guests":     {kind: follows, column: "cluster_id", owner: "clusters"},
	"rolling":        {kind: follows, column: "run_id", owner: "runs"},
	"rollouts":       {kind: follows, column: "run_id", owner: "runs"},
	"run_events":     {kind: follows, column: "run_id", owner: "runs"},

	"images":   {kind: shared},
	"releases": {kind: shared},
	"settings": {kind: shared},
	"tenants":  {kind: shared, seen: "id IN (%s)"},
	// Which CVEs there are says something about the hosts that have them.
	"vulns": {kind: shared, seen: "cve IN (SELECT cve FROM main.vuln_counts WHERE tenant_id IN (%s))"},

	"recovery_codes": {kind: hidden},
	"roles":          {kind: hidden},
	"sessions":       {kind: hidden},
	"setup_links":    {kind: hidden},
	"users":          {kind: hidden},
}

// inserted are the tables that are read in the order things were added,
// which is their rowid. A view has none, so it is a column there.
var inserted = map[string]bool{"agents": true, "console_sessions": true, "jobs": true, "runs": true}

// views are the statements that put a view over every table, with only the
// rows of these tenants. They hide the tables of the same names.
func (a access) views() []string {
	var out []string
	in := a.list()
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		b, where := tables[name], ""
		switch b.kind {
		case owned:
			where = "tenant_id IN (" + in + ")"
		case follows:
			// Row by row: most pages ask for one host's rows, and a list of
			// all the tenant's hosts first would cost more than the page.
			where = "EXISTS (SELECT 1 FROM main." + b.owner + " o WHERE o.id = t." + b.column + " AND o.tenant_id IN (" + in + "))"
		case shared:
			where = strings.ReplaceAll(cmp.Or(b.seen, "1"), "%s", in)
		default:
			where = "0"
		}
		columns := "*"
		if inserted[name] {
			columns = "t.rowid, t.*"
		}
		out = append(out, fmt.Sprintf("CREATE TEMP VIEW %s AS SELECT %s FROM main.%s t WHERE %s", name, columns, name, where))
	}
	return out
}

// refused is how a trigger's error is recognized.
const refused = "belongs to another tenant"

// triggers are the statements that make the writing connection refuse what
// isn't the tenants' named in temp.may. While that is empty, the server
// works for itself.
func triggers() []string {
	out := []string{"CREATE TEMP TABLE may (tenant_id INTEGER PRIMARY KEY)"}
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		b := tables[name]
		// For a row that is there (OLD) or that is to be there (NEW).
		denied := func(row string) string {
			switch b.kind {
			case owned:
				return "NOT EXISTS (SELECT 1 FROM temp.may WHERE tenant_id = " + row + ".tenant_id)"
			case follows:
				return "NOT EXISTS (SELECT 1 FROM main." + b.owner + " o JOIN temp.may m ON m.tenant_id = o.tenant_id WHERE o.id = " + row + "." + b.column + ")"
			}
			return "1"
		}
		gone := denied("OLD")
		if b.kind == follows {
			// The owner is deleted first, and that was checked: then the
			// rows that follow it go too.
			gone += " AND EXISTS (SELECT 1 FROM main." + b.owner + " WHERE id = OLD." + b.column + ")"
		}
		for _, t := range [][2]string{
			{"INSERT", denied("NEW")},
			{"UPDATE", "(" + denied("OLD") + " OR " + denied("NEW") + ")"},
			{"DELETE", gone},
		} {
			out = append(out, fmt.Sprintf("CREATE TEMP TRIGGER keep_%s_%s BEFORE %s ON main.%s WHEN EXISTS (SELECT 1 FROM temp.may) AND %s BEGIN SELECT RAISE(ABORT, '%s %s'); END",
				name, strings.ToLower(t[0]), t[0], name, t[1], name, refused))
		}
	}
	return out
}

// notTheirs makes a trigger's refusal the same "not found" as for something
// that doesn't exist.
func notTheirs(err error) error {
	if err != nil && strings.Contains(err.Error(), refused) {
		return fmt.Errorf("%w (%v)", ErrNotFound, err)
	}
	return err
}

// AddTenant adds a tenant with the groups everybody has.
func (s *Store) AddTenant(ctx context.Context, name string) (int64, error) {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	res, err := tx.ExecContext(ctx, `INSERT INTO tenants (name, created_at) VALUES (?, ?)`, clip(name), now)
	if isUnique(err) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO groups (tenant_id, name, builtin, created_at)
		VALUES (?1, 'Default', 'default', ?2), (?1, 'Proxmox nodes', 'pve-nodes', ?2)`, id, now); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}
