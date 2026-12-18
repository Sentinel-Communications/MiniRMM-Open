package patcher

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func TestParseAptOnlyUpgradeReal(t *testing.T) {
	// Real output, Debian 13: `apt-get -s install --only-upgrade openssl:amd64
	// linux-image-amd64 tzdata` (the kernel meta-package is not installed in
	// this container and is skipped). openssl pulls two library upgrades.
	pkgs := ParseAptSimulate(fixture(t, "apt-debian13-only-upgrade.txt"))
	if len(pkgs) != 4 {
		t.Fatalf("%d packages: %+v", len(pkgs), pkgs)
	}
	names := map[string]bool{}
	for _, p := range pkgs {
		names[p.Name] = true
		if p.Action != api.ActionUpgrade {
			t.Errorf("%s: %s", p.Name, p.Action)
		}
	}
	for _, n := range []string{"openssl", "libssl3t64", "openssl-provider-legacy", "tzdata"} {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
}

func TestParseDnf4Transaction(t *testing.T) {
	pkgs, ok := ParseDnfTransaction(fixture(t, "dnf4-upgrade-assumeno.txt"))
	if !ok {
		t.Fatal("no table")
	}
	want := []struct{ name, arch, action, ver string }{
		{"openssl", "x86_64", "upgrade", "1:3.5.10-1.el9_9"},
		{"openssl-libs", "x86_64", "upgrade", "1:3.5.10-1.el9_9"},
		{"python3-a-rather-long-package-name-for-wrapping", "noarch", "upgrade", "1.2-3.el9_9"},
		{"kernel-core", "x86_64", "install", "5.14.0-611.el9_9"},
		{"oldkernel-tools", "x86_64", "remove", "5.14.0-500.el9"},
		{"libnewdep", "x86_64", "install", "2.0-1.el9"},
		{"legacy-plugin", "x86_64", "remove", "0.9-1.el9"},
	}
	if len(pkgs) != len(want) {
		t.Fatalf("%d: %+v", len(pkgs), pkgs)
	}
	for i, w := range want {
		p := pkgs[i]
		v := p.Available
		if p.Action == api.ActionRemove {
			v = p.Current
		}
		if p.Name != w.name || p.Arch != w.arch || p.Action != w.action || v != w.ver {
			t.Errorf("%d: %+v, want %+v", i, p, w)
		}
	}
}

func TestParseDnf5Transaction(t *testing.T) {
	pkgs, ok := ParseDnfTransaction(fixture(t, "dnf5-upgrade-assumeno.txt"))
	if !ok || len(pkgs) != 3 {
		t.Fatalf("%v %+v", ok, pkgs)
	}
	if pkgs[0].Name != "openssl" || pkgs[0].Current != "1:3.5.9-1.fc43" || pkgs[0].Available != "1:3.5.10-1.fc43" || pkgs[0].Action != "upgrade" {
		t.Errorf("%+v", pkgs[0])
	}
	if pkgs[2].Name != "libfoo" || pkgs[2].Action != "install" {
		t.Errorf("%+v", pkgs[2])
	}
	if _, ok := ParseDnfTransaction([]byte("Dependencies resolved.\nNothing to do.\nComplete!\n")); ok {
		t.Error("table found in 'Nothing to do'")
	}
}

func TestParseApkTransaction(t *testing.T) {
	pkgs := ParseApkTransaction(fixture(t, "apk-upgrade-simulate.txt"))
	if len(pkgs) != 3 || pkgs[0].Action != "upgrade" || pkgs[0].Current != "1.36.1-r15" || pkgs[0].Available != "1.36.1-r19" ||
		pkgs[1].Action != "install" || pkgs[1].Available != "1.0-r0" || pkgs[2].Action != "remove" || pkgs[2].Name != "oldthing" {
		t.Fatalf("%+v", pkgs)
	}
}

func scanOf(pkgs ...api.PackageUpdate) *api.ScanReport {
	return &api.ScanReport{Manager: "apt", ScannedAt: time.Now(), SecurityKnown: true, Packages: pkgs}
}

var (
	pOpenssl = api.PackageUpdate{Name: "openssl", Arch: "amd64", Current: "3.5.1", Available: "3.5.10", Security: true, Action: api.ActionUpgrade}
	pLibssl  = api.PackageUpdate{Name: "libssl3t64", Arch: "amd64", Current: "3.5.1", Available: "3.5.10", Security: true, Action: api.ActionUpgrade}
	pTzdata  = api.PackageUpdate{Name: "tzdata", Arch: "all", Current: "2025b", Available: "2026f", Action: api.ActionUpgrade}
	pKernel  = api.PackageUpdate{Name: "linux-image-6.12.60-amd64", Arch: "amd64", Available: "6.12.60-1", Action: api.ActionInstall}
	pOld     = api.PackageUpdate{Name: "oldpkg", Arch: "amd64", Current: "1.0", Action: api.ActionRemove}
)

func isRefusal(err error, reapproval bool) bool {
	var r *Refusal
	return errors.As(err, &r) && r.NeedsReapproval == reapproval
}

func TestSelect(t *testing.T) {
	sc := scanOf(pOpenssl, pLibssl, pTzdata, pKernel, pOld)
	sel, err := Select(sc, "apt", PatchRequest{Scope: ScopeSecurity})
	if err != nil || len(sel) != 2 {
		t.Fatalf("security: %v %+v", err, sel)
	}
	sel, _ = Select(sc, "apt", PatchRequest{Scope: ScopeAll})
	if len(sel) != 3 { // upgrades only: never the install or the removal
		t.Fatalf("all: %+v", sel)
	}
	if got := argNames("apt", sel); strings.Join(got, " ") != "openssl:amd64 libssl3t64:amd64 tzdata" {
		t.Errorf("apt names %v", got)
	}
	for _, c := range []struct {
		name string
		sc   *api.ScanReport
		mgr  string
		req  PatchRequest
	}{
		{"no scan", nil, "apt", PatchRequest{Scope: ScopeAll}},
		{"failed scan", &api.ScanReport{Manager: "apt", Error: "boom"}, "apt", PatchRequest{Scope: ScopeAll}},
		{"other manager", sc, "dnf", PatchRequest{Scope: ScopeAll}},
		{"bad scope", sc, "apt", PatchRequest{Scope: "everything"}},
		{"apk security", &api.ScanReport{Manager: "apk"}, "apk", PatchRequest{Scope: ScopeSecurity}},
		{"option injection", scanOf(api.PackageUpdate{Name: "-oAPT::x=1", Action: api.ActionUpgrade}), "apt", PatchRequest{Scope: ScopeAll}},
	} {
		if _, err := Select(c.sc, c.mgr, c.req); !isRefusal(err, false) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Approved packages no longer pending are skipped; only pending ones
	// are requested.
	sel, err = Select(sc, "apt", PatchRequest{Approved: []api.PackageUpdate{{Name: "nginx", Arch: "amd64", Action: api.ActionUpgrade}, pTzdata}})
	if err != nil || len(sel) != 1 || sel[0].Name != "tzdata" {
		t.Errorf("approved selection: %v %+v", err, sel)
	}
}

func TestCheck(t *testing.T) {
	sc := scanOf(pOpenssl, pLibssl, pTzdata, pKernel)
	// Upgrades in the scan plus a new dependency: fine.
	if _, err := Check([]api.PackageUpdate{pOpenssl, pLibssl, pKernel}, sc, nil, false); err != nil {
		t.Fatal(err)
	}
	// A removal: needs re-approval.
	if _, err := Check([]api.PackageUpdate{pOpenssl, pOld}, sc, nil, false); !isRefusal(err, true) {
		t.Errorf("removal: %v", err)
	}
	// Downgrade, reinstall, other: same.
	for _, a := range []string{ActionDowngrade, ActionReinstall, ActionOther} {
		p := pTzdata
		p.Action = a
		if _, err := Check([]api.PackageUpdate{p}, sc, nil, false); !isRefusal(err, true) {
			t.Errorf("%s: %v", a, err)
		}
	}
	// An upgrade the scan did not list: refused.
	nginx := api.PackageUpdate{Name: "nginx", Arch: "amd64", Available: "2", Action: api.ActionUpgrade}
	if _, err := Check([]api.PackageUpdate{pOpenssl, nginx}, sc, nil, false); !isRefusal(err, false) {
		t.Errorf("unlisted upgrade: %v", err)
	}
	// A newer version than scanned: allowed with a note.
	newer := pOpenssl
	newer.Available = "3.5.11"
	if notes, err := Check([]api.PackageUpdate{newer}, sc, nil, false); err != nil || len(notes) != 1 {
		t.Errorf("newer: %v %v", err, notes)
	}

	// With an approved transaction: must match exactly.
	appr := []api.PackageUpdate{pOpenssl, pLibssl, pKernel, pOld}
	sc2 := scanOf(pOpenssl, pLibssl, pKernel, pOld)
	if _, err := Check(appr, sc2, appr, false); err != nil {
		t.Fatalf("exact approved: %v", err)
	}
	// Approved but not in the transaction (already upgraded, or a removal
	// that did not happen): fine, noted.
	if notes, err := Check([]api.PackageUpdate{pOpenssl, pKernel}, sc2, appr, false); err != nil || len(notes) != 1 {
		t.Errorf("subset of approval: %v %v", err, notes)
	}
	// A newer version than approved: needs re-approval, unless the policy
	// accepts newer versions. An older one never passes.
	if _, err := Check([]api.PackageUpdate{newer, pLibssl, pKernel, pOld}, sc2, appr, false); !isRefusal(err, true) {
		t.Errorf("version changed: %v", err)
	}
	if notes, err := Check([]api.PackageUpdate{newer, pLibssl}, sc2, appr, true); err != nil || len(notes) == 0 {
		t.Errorf("accept newer: %v %v", err, notes)
	}
	older := pOpenssl
	older.Available = "3.5.9"
	if _, err := Check([]api.PackageUpdate{older}, sc2, appr, true); !isRefusal(err, true) {
		t.Errorf("older than approved: %v", err)
	}
	// A removal that was not approved.
	if _, err := Check([]api.PackageUpdate{pOpenssl, pOld}, sc2, appr[:3], false); !isRefusal(err, true) {
		t.Errorf("unapproved removal: %v", err)
	}
	extra := api.PackageUpdate{Name: "libnew", Arch: "amd64", Available: "1", Action: api.ActionInstall}
	if _, err := Check(append(appr[:4:4], extra), sc2, appr, false); !isRefusal(err, true) {
		t.Errorf("extra dependency: %v", err)
	}
}

func TestPatchApt(t *testing.T) {
	sim := "Inst libssl3t64 [3.5.1] (3.5.10 Debian-Security:13/stable-security [amd64])\nInst openssl [3.5.1] (3.5.10 Debian-Security:13/stable-security [amd64])\n"
	f := &fakeSys{
		paths: map[string]bool{"apt-get": true, "dpkg": true},
		cmds: map[string][]fakeCmd{
			"apt-get update -q": {{out: "Hit:1 x\n"}},
			"apt-get -s -q -o Debug::NoLocking=1 install --only-upgrade openssl:amd64 libssl3t64:amd64": {{out: sim}},
			"apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --no-remove install --only-upgrade openssl:amd64 libssl3t64:amd64": {
				{code: 100, errb: "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 42 (unattended-upgr)\n"},
				{out: "Setting up openssl (3.5.10) ...\n"},
			},
		},
	}
	oldRetry := lockRetry
	lockRetry = time.Millisecond
	defer func() { lockRetry = oldRetry }()
	p := &Apt{env: f.env(t.TempDir(), true, "")}
	var out bytes.Buffer
	o, err := Patch(context.Background(), p, scanOf(pOpenssl, pLibssl, pTzdata), PatchRequest{Scope: ScopeSecurity}, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(o.Transaction) != 2 || SummaryLine(o) != "2 upgraded" {
		t.Fatalf("%+v", o)
	}
	for _, want := range []string{"Requested upgrades (2", "Simulated transaction (2", "lock held; retrying", "Setting up openssl"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}

	// A simulation that removes a package: nothing is applied.
	f2 := &fakeSys{
		paths: map[string]bool{"apt-get": true, "dpkg": true},
		cmds: map[string][]fakeCmd{
			"apt-get update -q": {{}},
			"apt-get -s -q -o Debug::NoLocking=1 install --only-upgrade tzdata": {{out: "Remv oldpkg [1.0]\nInst tzdata [2025b] (2026f Debian:13.8/stable [all])\n"}},
		},
	}
	p2 := &Apt{env: f2.env(t.TempDir(), true, "")}
	out.Reset()
	_, err = Patch(context.Background(), p2, scanOf(pTzdata), PatchRequest{Scope: ScopeAll}, &out)
	if !isRefusal(err, true) {
		t.Fatalf("removal not refused: %v", err)
	}
	for _, c := range f2.calls {
		if strings.HasPrefix(c, "apt-get -y") {
			t.Fatal("applied despite refusal")
		}
	}

	// Dry run: simulated and checked, not applied.
	f4 := &fakeSys{
		paths: map[string]bool{"apt-get": true, "dpkg": true},
		cmds: map[string][]fakeCmd{
			"apt-get update -q": {{}},
			"apt-get -s -q -o Debug::NoLocking=1 install --only-upgrade tzdata": {{out: "Inst tzdata [2025b] (2026f Debian:13.8/stable [all])\n"}},
		},
	}
	out.Reset()
	if _, err := Patch(context.Background(), &Apt{env: f4.env("", true, "")}, scanOf(pTzdata), PatchRequest{Scope: ScopeAll, DryRun: true}, &out); err != nil || !strings.Contains(out.String(), "Dry run") {
		t.Fatalf("dry run: %v\n%s", err, out.String())
	}
	for _, c := range f4.calls {
		if strings.HasPrefix(c, "apt-get -y") {
			t.Fatal("dry run applied")
		}
	}

	// Nothing pending: no package manager call at all.
	f3 := &fakeSys{}
	o, err = Patch(context.Background(), &Apt{env: f3.env("", true, "")}, scanOf(pTzdata), PatchRequest{Scope: ScopeSecurity}, &out)
	if err != nil || len(f3.calls) != 0 || SummaryLine(o) != "nothing to patch" {
		t.Fatalf("%v %v", err, f3.calls)
	}
}

func TestPatchDnfAndApk(t *testing.T) {
	dsc := &api.ScanReport{Manager: "dnf", ScannedAt: time.Now(), SecurityKnown: true, Packages: []api.PackageUpdate{
		{Name: "openssl", Arch: "x86_64", Available: "1:3.5.10-1.el9_9", Security: true, Action: api.ActionUpgrade},
		{Name: "openssl-libs", Arch: "x86_64", Available: "1:3.5.10-1.el9_9", Security: true, Action: api.ActionUpgrade},
	}}
	table := "Upgrading:\n openssl   x86_64  1:3.5.10-1.el9_9  baseos  1.4 M\n openssl-libs  x86_64  1:3.5.10-1.el9_9  baseos  2.1 M\n\nTransaction Summary\n"
	f := &fakeSys{
		paths: map[string]bool{"dnf": true},
		cmds: map[string][]fakeCmd{
			"dnf -q makecache": {{}},
			"dnf --setopt=metadata_expire=never --assumeno upgrade openssl.x86_64 openssl-libs.x86_64": {{out: table + "Operation aborted.\n", code: 1}},
			"dnf --setopt=metadata_expire=never -y upgrade openssl.x86_64 openssl-libs.x86_64":         {{out: "Complete!\n"}},
		},
	}
	var out bytes.Buffer
	if o, err := Patch(context.Background(), &Dnf{env: f.env("", false, "")}, dsc, PatchRequest{Scope: ScopeSecurity}, &out); err != nil || SummaryLine(o) != "2 upgraded" {
		t.Fatalf("dnf: %v\n%s", err, out.String())
	}
	// The dnf 4 fixture's table upgrades a package the scan does not list
	// and removes two: refused either way, nothing applied.
	f.cmds["dnf --setopt=metadata_expire=never --assumeno upgrade openssl.x86_64 openssl-libs.x86_64"] = []fakeCmd{{out: string(fixture(t, "dnf4-upgrade-assumeno.txt")), code: 1}}
	f.calls = nil
	if _, err := Patch(context.Background(), &Dnf{env: f.env("", false, "")}, dsc, PatchRequest{Scope: ScopeSecurity}, &out); !isRefusal(err, false) || strings.Contains(strings.Join(f.calls, "\n"), " -y ") {
		t.Fatalf("dnf removal: %v", err)
	}

	asc := &api.ScanReport{Manager: "apk", ScannedAt: time.Now(), Packages: []api.PackageUpdate{{Name: "busybox", Current: "1.36.1-r15", Available: "1.36.1-r19", Action: api.ActionUpgrade}}}
	fa := &fakeSys{
		paths: map[string]bool{"apk": true},
		cmds: map[string][]fakeCmd{
			"apk update -q":                        {{}},
			"apk upgrade -s busybox":               {{out: "(1/1) Upgrading busybox (1.36.1-r15 -> 1.36.1-r19)\nOK: 8 MiB in 15 packages\n"}},
			"apk upgrade --no-interactive busybox": {{out: "(1/1) Upgrading busybox (1.36.1-r15 -> 1.36.1-r19)\nOK\n"}},
		},
	}
	if o, err := Patch(context.Background(), &Apk{env: fa.env("", false, "")}, asc, PatchRequest{Scope: ScopeAll}, &out); err != nil || SummaryLine(o) != "1 upgraded" {
		t.Fatalf("apk: %v\n%s", err, out.String())
	}
}
