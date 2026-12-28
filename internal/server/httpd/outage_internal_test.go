package httpd

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// TestLayoutOfTenants: "everything" and groups are the tenant's own, and a
// guest behind another tenant's node learns no names from there.
func TestLayoutOfTenants(t *testing.T) {
	host := func(id string) thing { return thing{ID: id} }
	sw := thing{Device: true, ID: "switch"}
	l := &layout{known: map[thing][]thing{}, places: map[thing]place{
		host("node"):  {name: "acme-node", tenant: 1, group: 2},
		host("own"):   {name: "acme-web", tenant: 1, group: 1, node: host("node")},
		host("guest"): {name: "zeta-web", tenant: 2, group: 7, node: host("node")},
		host("other"): {name: "zeta-db", tenant: 2, group: 7},
		sw:            {name: "acme-switch", tenant: 1},
	}}
	l.fronts = []*front{{thing: sw, members: membersOf(1, store.Scope{All: true}), before: map[string]bool{}}}
	for x := range l.places {
		l.names = append(l.names, x)
	}
	slices.SortFunc(l.names, func(a, b thing) int { return strings.Compare(a.ID, b.ID) })

	if got := l.behind(host("other")); len(got) != 0 {
		t.Errorf("a host is behind another tenant's switch: %v", got)
	}
	if got := l.through(host("own")); got != "acme-node, acme-switch" {
		t.Errorf("its own: %q", got)
	}
	if got := l.behind(host("guest")); !slices.Equal(got, []thing{host("node"), sw}) {
		t.Errorf("a guest on another tenant's node is behind %v", got)
	}
	if got := l.through(host("guest")); got != "its Proxmox node, the network of its Proxmox node" {
		t.Errorf("a guest is told %q", got)
	}
	if got := l.inside(host("node")); strings.Contains(got, "zeta") || !strings.Contains(got, "acme-web") || !strings.Contains(got, "hosts of other tenants") {
		t.Errorf("the node's alert: %q", got)
	}

	now := time.Now()
	on := func(name string, tenant int64, c store.Scope) *store.Maintenance {
		return &store.Maintenance{Name: name, Tenant: tenant, Scope: c, Start: now.Add(-time.Hour), End: now.Add(time.Hour)}
	}
	l.maintenance = []*store.Maintenance{on("zeta's", 2, store.Scope{All: true})}
	v := newView(nil, l, nil, now)
	if v.maintenance(host("own")) != nil || v.maintenance(host("other")) == nil {
		t.Error("everything isn't everything of the tenant's")
	}
	l.maintenance = []*store.Maintenance{on("acme secret", 1, store.Scope{Hosts: []string{"node"}})}
	v = newView(nil, l, nil, now)
	if m := v.maintenance(host("guest")); m == nil || strings.Contains(m.text(now), "acme") || strings.Contains(m.Name, "acme") {
		t.Errorf("the maintenance of its node: %v", m)
	}
	if m := v.maintenance(host("own")); m == nil || m.Name != "acme secret" {
		t.Errorf("one's own maintenance: %v", m)
	}
}
