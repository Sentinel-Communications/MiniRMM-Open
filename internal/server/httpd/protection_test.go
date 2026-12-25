package httpd_test

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// TestProtectionAlerts: a Windows machine without working antivirus or with
// BitLocker suspended is a problem, after some time.
func TestProtectionAlerts(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	a := newFakeAgent(t, ts, "win", "0.22.0", api.RoleGuest, "bc:24:11:00:00:01")
	a.f.OSID, a.f.OSPretty = "windows", "Windows 11 Pro"
	a.f.CPUs, a.f.Disks = 2, []api.DiskUse{{Mount: "C:", FS: "NTFS", TotalKB: 100 << 20, AvailKB: 50 << 20}}
	page := "/hosts/" + a.id
	health := func() string {
		t.Helper()
		_, body := b.get(page + "?tab=health")
		return between(body, "<h2>Protection</h2>", "</section>")
	}
	a.checkin()
	if s := health(); !strings.Contains(s, "Update it to 0.22 or later") {
		t.Errorf("an agent that doesn't report it: %s", s)
	}

	now := time.Now()
	good := func() *api.Protection {
		return &api.Protection{At: now, OthersKnown: true, DrivesKnown: true,
			Defender: &api.Defender{On: true, Realtime: true, Tamper: true, Definitions: "1.441.2.0", DefinitionsAt: now.Add(-24 * time.Hour), ScannedAt: now.Add(-48 * time.Hour)},
			Drives:   []api.DriveProtection{{Drive: "C:", System: true, State: api.DriveOn, Percent: 100, Method: "XTS-AES 128"}, {Drive: "D:", State: api.DriveOff}}}
	}
	// after reports p, and returns the alerts that come at once and those
	// that come only after d.
	after := func(p *api.Protection, d time.Duration) (first, then []string) {
		t.Helper()
		look := func() []string {
			t.Helper()
			seen := map[int64]bool{}
			al, err := ts.st.ListAlerts(ctx, store.AlertFilter{AgentID: a.id}, 100)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range al {
				seen[x.ID] = true
			}
			ts.st.TouchAgent(a.id, now)
			ts.srv.AlertsOnce(ctx, now)
			al, _ = ts.st.ListAlerts(ctx, store.AlertFilter{AgentID: a.id}, 100)
			var out []string
			for _, x := range al {
				if !seen[x.ID] {
					out = append(out, strings.TrimPrefix(x.Title, "win: "))
				}
			}
			slices.Sort(out)
			return out
		}
		a.f.Protection = p
		a.checkin()
		first = look()
		now = now.Add(d)
		then = look()
		return first, then
	}
	none := func(what string, p *api.Protection, d time.Duration) {
		t.Helper()
		if first, then := after(p, d); len(first)+len(then) != 0 {
			t.Errorf("%s: %q, then %q", what, first, then)
		}
	}
	one := func(p *api.Protection, d time.Duration, want string) {
		t.Helper()
		first, then := after(p, d)
		if len(first) != 0 || !slices.Equal(then, []string{want}) {
			t.Errorf("%q, then %q; want %q", first, then, want)
		}
		// It ends with the next good reading.
		if first, then := after(good(), time.Minute); !slices.Equal(first, []string{"resolved: " + want}) || len(then) != 0 {
			t.Errorf("after %q: %q %q", want, first, then)
		}
	}
	none("all is well", good(), 48*time.Hour)

	p := good()
	p.Defender.Realtime = false
	none("only for a moment", p, 14*time.Minute)
	none("back on", good(), time.Hour)
	p = good()
	p.Defender.Realtime = false
	one(p, 15*time.Minute, "Microsoft Defender doesn't check files as they are used: its real-time protection is off")
	p = good()
	p.Defender = &api.Defender{}
	one(p, 15*time.Minute, "Microsoft Defender is off, and there is no other antivirus program")
	p.OthersKnown = false
	one(p, 15*time.Minute, "Microsoft Defender is off, and Windows doesn't know whether another antivirus program is on")
	p.Others = []api.Antivirus{{Name: "ESET Security", On: true, Current: true}}
	none("another one is on", p, time.Hour)
	p = good()
	p.Defender.On, p.Defender.Passive, p.Others = true, true, []api.Antivirus{{Name: "ESET Security", Current: true}}
	one(p, 15*time.Minute, "no antivirus program is on (ESET Security is off)")
	p.OthersKnown, p.Others = false, nil
	none("a server where Defender leaves it to another", p, time.Hour)
	p.Others = []api.Antivirus{{Name: "ESET Security", On: true}}
	one(p, 24*time.Hour, "the definitions of ESET Security are out of date")
	p = good()
	p.Defender = nil
	one(p, 15*time.Minute, "no antivirus program is on")
	none("a server without Defender", &api.Protection{At: now}, time.Hour)
	unread := &api.Protection{At: now, Error: "PowerShell took too long."}
	none("nothing could be read", unread, 23*time.Hour)
	none("read again", good(), time.Hour)
	one(unread, 24*time.Hour, "its antivirus can't be checked (PowerShell took too long)")
	unread = good()
	unread.Defender, unread.DefenderError = nil, "Timed out"
	one(unread, 24*time.Hour, "its antivirus can't be checked (Timed out)")
	unread.Others = []api.Antivirus{{Name: "ESET Security", On: true, Current: true}}
	none("Defender can't be read, but another one is on", unread, 48*time.Hour)

	// What can't be looked at now isn't solved, and nothing new either.
	p = good()
	p.Defender.Realtime, p.Defender.Threats, p.Drives[1].State = false, []string{"A"}, api.DriveSuspended
	if first, then := after(p, 24*time.Hour); len(first) != 0 || len(then) != 3 {
		t.Errorf("three problems: %q, then %q", first, then)
	}
	failed := &api.Protection{At: now, Error: "PowerShell took too long"}
	none("three problems, and then nothing can be read", failed, 23*time.Hour)
	unread = good()
	unread.Defender.ThreatsError, unread.Drives, unread.DrivesError = "Timed out", nil, "Timed out"
	if first, then := after(unread, 48*time.Hour); len(first) != 1 || !strings.Contains(first[0], "resolved: Microsoft Defender doesn't check files") || len(then) != 0 {
		t.Errorf("a part can be read again: %q, then %q", first, then)
	}
	if first, _ := after(good(), time.Minute); len(first) != 2 {
		t.Errorf("all can be read again: %q", first)
	}
	p = good()
	p.Defender.Realtime = false
	none("just seen", p, 10*time.Minute)
	none("just seen, and then nothing can be read", failed, 23*time.Hour)
	if first, _ := after(p, time.Minute); len(first) != 1 {
		t.Errorf("still so a day later: %q", first)
	}
	after(good(), time.Minute)
	p = good()
	p.Defender.DefinitionsAt = now.Add(-8 * 24 * time.Hour)
	one(p, 4*time.Hour, "Microsoft Defender's definitions are old, from "+p.Defender.DefinitionsAt.Local().Format(time.DateOnly))
	p = good()
	p.Defender.Threats = []string{"A", "B", "C", "D", "E"}
	one(p, 15*time.Minute, "Microsoft Defender found something it hasn't removed: A, B, C and 2 more")
	p = good()
	p.Drives[1].State = api.DriveSuspended
	none("suspended for an update", p, 23*time.Hour)
	none("on again", good(), time.Hour)
	p = good()
	p.Drives[1].State = api.DriveSuspended
	one(p, 24*time.Hour, "BitLocker is suspended on drive D: (encrypted, but its key is open to anyone)")
	p = good()
	p.Drives[0].State = api.DriveOff
	none("no BitLocker, and nobody asked for it", p, 48*time.Hour)
	p.Drives[0].State = api.DriveWaiting
	none("never activated", p, 48*time.Hour)

	// The settings.
	form := url.Values{"enabled": {"1"}, "disk_pct": {"90"}, "mem_pct": {"95"}, "load_per_cpu": {"2"}, "sustain_min": {"15"}, "antivirus": {"1"}, "encryption": {"1"}}
	if r, _ := b.post("/settings/health", form); !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Fatal(flashOf(r))
	}
	if _, body := b.get("/settings/health"); !strings.Contains(body, `name="antivirus" checked`) || !strings.Contains(body, `name="encryption" checked`) || strings.Contains(body, `name="suspended" checked`) {
		t.Error("settings not saved")
	}
	one(p, 15*time.Minute, "BitLocker was never activated on drive C: (encrypted, but its key is open to anyone)")
	p.Drives[0].State = api.DriveOff
	one(p, 15*time.Minute, "the Windows drive C: isn't encrypted")
	p.Drives[0].State = api.DriveEncrypting
	none("on its way", p, time.Hour)
	p.Drives[0].State, p.Drives[1].State = api.DriveOn, api.DriveSuspended
	none("suspended, not asked for", p, 48*time.Hour)
	p = good()
	p.DrivesKnown, p.Drives = false, nil
	one(p, 15*time.Minute, "the Windows drive isn't encrypted: BitLocker isn't installed")
	p.DrivesError = "Provider load failure"
	one(p, 24*time.Hour, "whether the Windows drive is encrypted can't be checked (Provider load failure)")

	// A host can be left out of either.
	b.post(page+"/health-ignore", url.Values{"ignore": {"Antivirus\nSomeService\nbitlocker"}})
	p.Defender.On = false
	none("ignored", p, 48*time.Hour)
	b.post(page+"/health-ignore", url.Values{"ignore": {""}})
	form.Del("antivirus")
	form.Del("encryption")
	b.post("/settings/health", form)
	none("switched off", p, 48*time.Hour)
}

func TestProtectionPage(t *testing.T) {
	ts, b := m9Setup(t)
	a := newFakeAgent(t, ts, "win", "0.22.0", api.RoleGuest, "bc:24:11:00:00:01")
	a.f.OSID, a.f.CPUs, a.f.Disks = "windows", 2, []api.DiskUse{{Mount: "C:", TotalKB: 100, AvailKB: 50}}
	at := time.Date(2026, 12, 24, 22, 10, 0, 0, time.Local)
	show := func(p *api.Protection) string {
		t.Helper()
		p.At = time.Now()
		a.f.Protection = p
		a.checkin()
		_, body := b.get("/hosts/" + a.id + "?tab=health")
		return between(body, "<h2>Protection</h2>", "</section>")
	}
	has := func(body string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("lacks %q:\n%s", w, body)
			}
		}
	}
	has(show(&api.Protection{OthersKnown: true, DrivesKnown: true,
		Defender: &api.Defender{On: true, Realtime: true, Tamper: true, Definitions: "1.441.2.0", DefinitionsAt: at, Threats: []string{"Trojan:<b>"}},
		Drives: []api.DriveProtection{{Drive: "C:", System: true, State: api.DriveOn, Method: "XTS-AES 128"}, {Drive: "D:", State: api.DriveOff},
			{Drive: "E:", State: api.DriveEncrypting, Percent: 41, Method: "AES 256"}, {Drive: "F:", State: api.DriveSuspended}, {Drive: "G:", State: api.DriveWaiting}, {Drive: "H:", State: "new"}}}),
		`<span class="tag good">on</span> <span class="muted">programs can't switch it off (tamper protection)</span>`, `1.441.2.0 <span class="muted">from 2026-12-24 22:10 (`,
		"none known", "Trojan:&lt;b&gt;", `<dt>Other antivirus</dt><dd class="muted">none</dd>`, `<dt>Drive C:</dt><dd><span class="tag good">encrypted</span> <span class="muted">XTS-AES 128</span></dd>`,
		"<dt>Drive D:</dt><dd>not encrypted</dd>", "being encrypted (41%)", "BitLocker suspended", "never activated", "<dt>Drive H:</dt><dd>new</dd>")
	has(show(&api.Protection{Others: []api.Antivirus{{Name: "ESET", On: true}, {Name: "Old"}}}),
		`<span class="muted">not installed</span>`, "its definitions are out of date", `<dt>Old</dt><dd><span class="tag warn">off</span></dd>`, "not encrypted: BitLocker isn't installed")
	has(show(&api.Protection{Defender: &api.Defender{}}), `<dd><span class="tag warn">off</span></dd>`, "Windows Server doesn't keep track of it", "none that are left")
	has(show(&api.Protection{Defender: &api.Defender{}, Others: []api.Antivirus{{Name: "ESET", On: true}}}), "<dd>off, because another program protects this machine</dd>")
	has(show(&api.Protection{DefenderError: "Timed out", DrivesError: "Provider load failure"}), "can't be read: Timed out", "can't be read: Provider load failure")
	has(show(&api.Protection{Defender: &api.Defender{On: true, ThreatsError: "Busy"}}), "can't be read: Busy")
	has(show(&api.Protection{Defender: &api.Defender{On: true}}), "real-time protection is off")
	has(show(&api.Protection{Defender: &api.Defender{On: true, Passive: true}}), "passive: it leaves the protection to another program")
	has(show(&api.Protection{Error: "PowerShell took too long"}), "Can't be read: PowerShell took too long")

	// It is kept, cut to size, when the server writes it down.
	x := strings.Repeat("x", 600)
	long := &api.Protection{At: at, Error: x, DefenderError: x, DrivesError: x, Defender: &api.Defender{Definitions: strings.Repeat("1", 100), ThreatsError: x}}
	for range 40 {
		long.Defender.Threats = append(long.Defender.Threats, strings.Repeat("t", 600))
		long.Others = append(long.Others, api.Antivirus{Name: strings.Repeat("n", 300)})
		long.Drives = append(long.Drives, api.DriveProtection{Drive: strings.Repeat("d", 50), State: strings.Repeat("s", 50)})
	}
	show(long)
	if err := ts.st.Flush(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	h, err := ts.st.GetHealth(context.Background(), a.id)
	if err != nil || h.Protection == nil {
		t.Fatalf("%v %+v", err, h)
	}
	p := h.Protection
	if len(p.Error) != 500 || len(p.DefenderError) != 500 || len(p.DrivesError) != 500 || len(p.Defender.ThreatsError) != 500 || len(p.Defender.Definitions) != 64 || len(p.Defender.Threats) != 20 || len(p.Defender.Threats[0]) != 512 || len(p.Others) != 10 ||
		len(p.Others[9].Name) != 200 || len(p.Drives) != 32 || len(p.Drives[31].Drive) != 32 || len(p.Drives[31].State) != 32 {
		t.Errorf("not cut: %d %d %d %d %d", len(p.Error), len(p.Defender.Definitions), len(p.Defender.Threats), len(p.Others), len(p.Drives))
	}
	// Not on Linux.
	lin := newFakeAgent(t, ts, "lin", "0.22.0", api.RoleGuest, "bc:24:11:00:00:02")
	if _, body := b.get("/hosts/" + lin.id + "?tab=health"); strings.Contains(body, "<h2>Protection</h2>") {
		t.Error("shown for Linux")
	}
}
