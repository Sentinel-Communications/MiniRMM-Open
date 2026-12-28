package httpd_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// A backup of MiniRMM itself that fails, or doesn't run, is told once and
// then again every day or so; and when it works again.
func TestOwnBackup(t *testing.T) {
	ts, b := m9Setup(t)
	now := time.Now()
	seen := 0
	pass := func(after time.Duration, want ...string) string {
		t.Helper()
		// As often as the alert worker looks, or nearly.
		for end := now.Add(after); now.Before(end); {
			now = now.Add(30 * time.Minute)
			ts.srv.AlertsOnce(store.AsServer(t.Context()), now)
		}
		rows, err := ts.st.DB().Query(`SELECT id, title, body FROM alerts WHERE type LIKE 'backup-%' AND id > ? ORDER BY id`, seen)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var titles, text []string
		for rows.Next() {
			var title, body string
			if err := rows.Scan(&seen, &title, &body); err != nil {
				t.Fatal(err)
			}
			titles, text = append(titles, title), append(text, body)
		}
		if fmt.Sprint(titles) != fmt.Sprint(want) {
			t.Fatalf("alerts %q, want %q", titles, want)
		}
		return strings.Join(text, "\n")
	}
	backup := func(action, detail string) {
		t.Helper()
		if _, err := ts.st.DB().Exec(`INSERT INTO audit (tenant_id, at, actor, action, detail) VALUES (NULL, ?, 'cli', ?, ?)`, now.Unix(), action, detail); err != nil {
			t.Fatal(err)
		}
	}
	const never, failed, again = "MiniRMM's own backup has never run", "MiniRMM's own backup failed", "MiniRMM's own backup works again"

	pass(72 * time.Hour) // not set up: nothing to say
	if _, body := b.get("/settings/alerts"); !strings.Contains(body, "own backup: not set up.") {
		t.Error("the settings page doesn't say that there are no backups")
	}
	ts.srv.SetBackups("age1test")
	pass(30 * time.Hour)
	if s := pass(2*time.Hour, never); !strings.Contains(s, "systemctl status minirmm-backup.timer") {
		t.Errorf("text: %s", s)
	}
	pass(28 * time.Hour)
	pass(3*time.Hour, never)
	backup("backup", "path=x")
	good := now
	pass(time.Hour, again)

	// It fails every day: one alert each time.
	pass(22 * time.Hour)
	for range 3 {
		backup("backup.failed", "no space left on device")
		if s := pass(24*time.Hour, failed); !strings.Contains(s, "no space left on device") || !strings.Contains(s, "The last one that worked is from "+good.Format(time.RFC1123)) {
			t.Errorf("text: %s", s)
		}
	}
	_, body := b.get("/settings/alerts")
	if !strings.Contains(body, "own backup: FAILED on") {
		t.Error("the settings page doesn't say that it failed")
	}
	backup("backup", "path=x")
	pass(time.Hour, again)

	// It stops running.
	pass(28 * time.Hour)
	pass(2*time.Hour, "MiniRMM's own backup hasn't run for 30h")
	backup("backup", "path=x")
	pass(time.Hour, again)

	// Every week is enough, or it isn't checked at all.
	form := func(days string) url.Values {
		return url.Values{"quiet_start": {"22:00"}, "quiet_end": {"07:00"}, "dedup_minutes": {"60"}, "reboot_days": {"7"}, "weekly_day": {"1"}, "weekly_hour": {"8"}, "backup_days": {days}}
	}
	for _, bad := range []string{"-1", "366", "x", ""} {
		if r, _ := b.postCode("/settings/alerts", form(bad)); flashOf(r) == "Saved." {
			t.Errorf("%q days accepted", bad)
		}
	}
	if r, _ := b.postCode("/settings/alerts", form("7")); flashOf(r) != "Saved." {
		t.Fatal(flashOf(r))
	}
	pass(7 * 24 * time.Hour)
	pass(6*time.Hour, "MiniRMM's own backup hasn't run for 7d")
	b.postCode("/settings/alerts", form("0"))
	pass(96 * time.Hour)
	if _, body := b.get("/settings/alerts"); !strings.Contains(body, `name="backup_days" type="number" min="0" max="365" value="0"`) {
		t.Error("0 isn't kept")
	}
	b.postCode("/settings/alerts", form("1"))
	pass(28 * time.Hour) // starts over
	pass(3*time.Hour, "MiniRMM's own backup hasn't run for 12d")
}

// The settings page names the alerts that go nowhere, and the weekly report
// has a line on the backups.
func TestUnroutedAlerts(t *testing.T) {
	e := setupM6(t)
	_, body := e.b.get("/settings/alerts")
	if strings.Contains(body, "go nowhere") {
		t.Errorf("nothing goes nowhere: %s", between(body, "go nowhere", "</details>"))
	}
	f := e.emailForm()
	f.Del("enabled")
	e.saveChannel(t, "/settings/alerts/channels/email", f)
	_, body = e.b.get("/settings/alerts")
	if s := between(body, "go nowhere", "</details>"); !strings.Contains(s, "<li>Weekly report</li>") || !strings.Contains(s, "<li>Patch window summary</li>") || strings.Contains(s, "Agent offline") {
		t.Errorf("email is off: %s", s)
	}
	e.saveChannel(t, "/settings/alerts/channels/email", e.emailForm())
	monday := time.Date(2030, 1, 7, 8, 30, 0, 0, time.UTC)
	e.ts.srv.AlertsOnce(store.AsServer(t.Context()), monday)
	if m := mailsWith(e.smtp, "own backup: not set up"); len(m) != 1 {
		t.Errorf("%d reports with the backups' line", len(m))
	}
}
