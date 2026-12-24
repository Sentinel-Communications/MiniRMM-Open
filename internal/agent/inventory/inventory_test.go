package inventory

import (
	"slices"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func TestParsers(t *testing.T) {
	d := ParseDpkg("bash\t5.2.37-2\tii \nold\t1.0\trc \nlibc6:amd64\t2.41-12\tii \n")
	if len(d) != 2 || d[0].Name != "bash" || d[1].Version != "2.41-12" {
		t.Errorf("dpkg %+v", d)
	}
	r := ParseRPM("bash\t5.1.8-9.el9\tRocky Enterprise Software Foundation\ngpg-pubkey\t1-2\t(none)\nfoo\t1-1\t(none)\n")
	if len(r) != 2 || r[0].Publisher == "" || r[1].Publisher != "" {
		t.Errorf("rpm %+v", r)
	}
	a := ParseApk("musl-1.2.5-r10\npy3-foo-bar-2.0.1-r0\nlibxml2-2.13.4-r3\nbroken\n")
	if len(a) != 3 || a[0].Name != "musl" || a[0].Version != "1.2.5-r10" || a[1].Name != "py3-foo-bar" || a[2].Version != "2.13.4-r3" {
		t.Errorf("apk %+v", a)
	}
	if m := cpuModel("processor\t: 0\nmodel name\t: Intel(R) Core(TM) i5-8500T\n"); m != "Intel(R) Core(TM) i5-8500T" {
		t.Error(m)
	}
}

func TestHashAndTrim(t *testing.T) {
	inv := api.Inventory{CollectedAt: time.Now(), Software: []api.Software{{Name: "b", Version: "1"}, {Name: "A", Version: "2"}}}
	Trim(&inv)
	if inv.Software[0].Name != "A" {
		t.Error("not sorted")
	}
	h := Hash(inv)
	inv.CollectedAt = inv.CollectedAt.Add(time.Hour)
	if Hash(inv) != h {
		t.Error("the time changed the hash")
	}
	inv.Software[0].Version = "3"
	if Hash(inv) == h {
		t.Error("a change kept the hash")
	}
	s := State{}
	if !s.Due(time.Now()) {
		t.Error("never sent: due")
	}
	s.SentAt, s.Format = time.Now(), format
	if s.Due(time.Now().Add(time.Hour)) || !s.Due(time.Now().Add(25*time.Hour)) {
		t.Error("due")
	}
}

// Vulnerabilities are published by source package: dpkg's names it, and
// only where it differs from the package.
func TestDpkgSources(t *testing.T) {
	got := ParseDpkg("libssl3t64\t3.5.4-1\tii \topenssl\t3.5.4-1\nbash\t5.2-2+b1\tii \tbash\t5.2-2\ngone\t1\trc \tgone\t1\nold\t1\tii \n")
	want := []api.Software{{Name: "libssl3t64", Version: "3.5.4-1", Source: "openssl"}, {Name: "bash", Version: "5.2-2+b1", SourceVersion: "5.2-2"}, {Name: "old", Version: "1"}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

// The inventory goes out again after packages changed, and after an update
// to an agent that sends more.
func TestDueAgain(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	if err := SaveState(dir, State{SentAt: now}); err != nil || LoadState(dir).Due(now) {
		t.Fatalf("due right after it was sent (%v)", err)
	}
	if err := Changed(dir); err != nil || !LoadState(dir).Due(now) {
		t.Errorf("not due after a change (%v)", err)
	}
	if err := Changed(dir); err != nil {
		t.Errorf("nothing sent yet: %v", err)
	}
	if !(State{SentAt: now, Hash: "x"}).Due(now) {
		t.Error("not due after an update from an older agent")
	}
}
