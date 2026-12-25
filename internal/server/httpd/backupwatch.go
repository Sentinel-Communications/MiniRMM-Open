package httpd

// MiniRMM's own backup is a program of its own (minirmm-server backup, run
// by a timer) and leaves an entry in the audit log, whether it worked or
// not. This looks there: a backup that fails or no longer runs must not go
// unnoticed until it is needed.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/web"
)

const (
	backupStateKey = "backup"        // alert_state; Since: when backups were first expected
	backupLook     = 5 * time.Minute // between looks
	backupLate     = 6 * time.Hour   // beyond the usual interval
	backupAgain    = 30 * time.Hour  // between alerts while it stays wrong; one that fails daily has its own
)

// backupTold is the alert state's value.
type backupTold struct {
	Alert int64     `json:"alert,omitempty"` // the last one sent; 0: all is well
	At    time.Time `json:"at,omitzero"`
}

func (s *Server) checkBackup(ctx context.Context, now time.Time, c *alertSettings, states map[string]store.AlertState) error {
	st, expected := states[backupStateKey]
	if s.cfg.BackupRecipient == "" || c.BackupDays == 0 {
		if expected {
			return s.st.DeleteAlertState(ctx, backupStateKey)
		}
		return nil
	}
	if d := now.Sub(s.backupLooked); d >= 0 && d < backupLook {
		return nil
	}
	s.backupLooked = now
	b, err := s.st.LastBackups(ctx)
	if err != nil {
		return err
	}
	if !expected {
		st.Since = now
		if err := s.st.SetAlertState(ctx, backupStateKey, "", now); err != nil {
			return err
		}
	}
	var told backupTold
	_ = json.Unmarshal([]byte(st.Value), &told)
	title, body := backupProblem(b, st.Since, now, c.BackupDays)
	switch {
	case title != "" && (told.Alert == 0 || b.Failed && b.Last.After(told.At) || now.Sub(told.At) >= backupAgain):
		id, err := s.raiseID(ctx, now, alertIn{Type: alertBackupFailed, Key: "server", Path: "/audit?action=backup", Title: title, Body: body})
		if err != nil {
			return err
		}
		told = backupTold{Alert: id, At: now}
	case title == "" && told.Alert != 0:
		if err := s.endAlert(ctx, now, told.Alert, alertIn{Type: alertBackupOK, Key: "server", Path: "/audit?action=backup",
			Title: "MiniRMM's own backup works again", Body: "The backup of " + b.Good.Format(time.RFC1123) + " worked."}); err != nil {
			return err
		}
		told = backupTold{}
	default:
		return nil
	}
	v, err := json.Marshal(told)
	if err != nil {
		return err
	}
	return s.st.SetAlertState(ctx, backupStateKey, string(v), st.Since)
}

// backupProblem says what is wrong with the backups, or "". since is when
// they were first expected, days how often they should run.
func backupProblem(b store.Backups, since, now time.Time, days int) (title, body string) {
	good := "There is no earlier one that worked."
	if !b.Good.IsZero() {
		good = "The last one that worked is from " + b.Good.Format(time.RFC1123) + "."
	}
	const look = "\n\nOn the MiniRMM server, \"systemctl status minirmm-backup.timer minirmm-backup.service\" shows whether it runs, and \"journalctl -u minirmm-backup.service\" what it said."
	last := since // just set up: none can have run
	if b.Good.After(last) {
		last = b.Good
	}
	switch {
	case b.Failed:
		return "MiniRMM's own backup failed", fmt.Sprintf("The backup of %s failed: %s\n%s%s", b.Last.Format(time.RFC1123), strings.TrimSpace(b.Error), good, look)
	case now.Sub(last) <= time.Duration(days)*24*time.Hour+backupLate:
		return "", ""
	case b.Good.IsZero():
		return "MiniRMM's own backup has never run", "Backups are set up (backup_recipient in server.yaml), but none has run yet." + look
	}
	return "MiniRMM's own backup hasn't run for " + web.Duration(now.Sub(b.Good)), good + " It should run " + everyDays(days) + "." + look
}

func everyDays(n int) string {
	if n == 1 {
		return "every day"
	}
	return fmt.Sprintf("every %d days", n)
}

// backupLine is the backups' line in the weekly report and the settings.
func (s *Server) backupLine(ctx context.Context, now time.Time) (string, error) {
	if s.cfg.BackupRecipient == "" {
		return "MiniRMM's own backup: not set up", nil
	}
	b, err := s.st.LastBackups(ctx)
	if err != nil {
		return "", err
	}
	good := "none has worked yet"
	if !b.Good.IsZero() {
		good = "the last one that worked was " + web.Duration(now.Sub(b.Good)) + " ago"
	}
	if b.Failed {
		return "MiniRMM's own backup: FAILED on " + b.Last.Format("Jan 2, 15:04") + ", " + good, nil
	}
	return "MiniRMM's own backup: " + good, nil
}
