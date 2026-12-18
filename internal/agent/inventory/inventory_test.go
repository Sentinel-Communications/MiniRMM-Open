package inventory

import (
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
	s.SentAt = time.Now()
	if s.Due(time.Now().Add(time.Hour)) || !s.Due(time.Now().Add(25*time.Hour)) {
		t.Error("due")
	}
}
