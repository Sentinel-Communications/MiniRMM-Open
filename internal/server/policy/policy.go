// Package policy validates patch policies and works out their schedule.
//
// A schedule is days of the week plus a start time in an IANA time zone.
// Windows are computed in that zone, so 03:00 stays 03:00 local time across
// daylight saving changes. A start time that does not exist on a given day
// (the hour skipped in spring) moves forward by the gap, as time.Date does;
// one that happens twice (autumn) uses the first.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Limits on policy settings.
const (
	MaxBatch     = 100
	MaxThreshold = 1000
	MinWindow    = 15
	MaxWindow    = 24 * 60
)

var storageRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)

// DayNames are the schedule's days, bit 0 first.
var DayNames = []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// Location returns the policy's time zone ("" is the server's).
func Location(tz string) (*time.Location, error) {
	if tz == "" {
		return time.Local, nil
	}
	if strings.EqualFold(tz, "local") {
		return nil, errors.New(`use an IANA time zone name such as "Europe/Berlin", or leave it empty for the server's`)
	}
	return time.LoadLocation(tz)
}

// Validate checks a policy and fills in defaults for empty fields.
func Validate(p *store.Policy) error {
	if p.Days < 0 || p.Days > 127 {
		return errors.New("invalid days")
	}
	if _, _, err := clock(p.StartTime); err != nil {
		return err
	}
	if _, err := Location(p.TimeZone); err != nil {
		return fmt.Errorf("unknown time zone %q", p.TimeZone)
	}
	if p.NodeUnmovable == "" {
		p.NodeUnmovable = "shutdown"
	}
	if p.NodeLocalDisks == "" {
		p.NodeLocalDisks = "shutdown"
	}
	if p.NodeUnmovable != "shutdown" && p.NodeUnmovable != "block" {
		return errors.New("invalid choice for guests that cannot be migrated")
	}
	switch p.NodeLocalDisks {
	case "shutdown", "migrate", "block":
	default:
		return errors.New("invalid choice for guests with local disks")
	}
	switch p.ApprovalMode {
	case store.ModeAuto, store.ModeApprove, store.ModeAutoSecurity:
	default:
		return fmt.Errorf("unknown approval mode %q", p.ApprovalMode)
	}
	switch p.Scope {
	case "security", "all":
	default:
		return fmt.Errorf("unknown scope %q", p.Scope)
	}
	switch p.Reboot {
	case store.RebootNever, store.RebootIfRequired, store.RebootAlways:
	default:
		return fmt.Errorf("unknown reboot option %q", p.Reboot)
	}
	if p.BatchSize < 1 || p.BatchSize > MaxBatch {
		return fmt.Errorf("batch size must be 1 to %d", MaxBatch)
	}
	if p.FailureThreshold < 1 || p.FailureThreshold > MaxThreshold {
		return fmt.Errorf("failure threshold must be 1 to %d", MaxThreshold)
	}
	if p.WindowMinutes < MinWindow || p.WindowMinutes > MaxWindow {
		return fmt.Errorf("window must be %d minutes to %d hours", MinWindow, MaxWindow/60)
	}
	switch p.SnapshotFallback {
	case "":
		p.SnapshotFallback = store.FallbackSkip
	case store.FallbackSkip, store.FallbackPatch:
	case store.FallbackVzdump:
		if p.Snapshot && !storageRE.MatchString(p.VzdumpStorage) {
			return errors.New("the vzdump fallback needs a backup storage name (as in Proxmox, e.g. local or pbs)")
		}
	default:
		return fmt.Errorf("unknown snapshot fallback %q", p.SnapshotFallback)
	}
	if p.VzdumpStorage != "" && !storageRE.MatchString(p.VzdumpStorage) {
		return errors.New("invalid storage name")
	}
	if p.SnapshotKeep == 0 {
		p.SnapshotKeep = 2
	}
	if p.SnapshotKeep < 1 || p.SnapshotKeep > 20 {
		return errors.New("keep 1 to 20 snapshots per guest")
	}
	for _, x := range p.Extras {
		switch x {
		case api.KindDriver, api.KindFeature, api.KindOther, store.ExtraPrograms:
		default:
			return fmt.Errorf("unknown kind of Windows update %q", x)
		}
	}
	if len(p.ProgramSkip) > maxSkip {
		return fmt.Errorf("at most %d programs can be left alone", maxSkip)
	}
	for _, id := range p.ProgramSkip {
		if !programRE.MatchString(id) {
			return fmt.Errorf("%q is not a program ID as winget has them, like Mozilla.Firefox or Mozilla.*", id)
		}
	}
	return nil
}

// programRE is a winget ID, or the beginning of one with a * at the end.
var programRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._~@-]{0,199}\*?$`)

const maxSkip = 500

func clock(s string) (int, int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, 0, fmt.Errorf("start time %q is not HH:MM", s)
	}
	return t.Hour(), t.Minute(), nil
}

// slotOn is the window start on the calendar day of d (in loc). For a
// clock time skipped by a daylight saving change, time.Date may resolve to
// before the gap (02:30 → 01:30); move it forward by the gap instead, so a
// window never starts before its nominal time.
func slotOn(d time.Time, h, m int, loc *time.Location) time.Time {
	t := time.Date(d.Year(), d.Month(), d.Day(), h, m, 0, 0, loc)
	want, got := h*60+m, t.Hour()*60+t.Minute()
	if got < want && t.Day() == d.Day() {
		t = t.Add(time.Duration(want-got) * time.Minute)
	}
	return t
}

// LastSlot returns the latest scheduled window start at or before now, if
// the policy has a schedule.
func LastSlot(p store.Policy, now time.Time) (time.Time, bool) {
	if p.Days == 0 {
		return time.Time{}, false
	}
	loc, err := Location(p.TimeZone)
	if err != nil {
		return time.Time{}, false
	}
	h, m, err := clock(p.StartTime)
	if err != nil {
		return time.Time{}, false
	}
	local := now.In(loc)
	for i := 0; i <= 7; i++ {
		d := local.AddDate(0, 0, -i)
		if p.Days&(1<<int(d.Weekday())) == 0 {
			continue
		}
		if s := slotOn(d, h, m, loc); !s.After(now) {
			return s, true
		}
	}
	return time.Time{}, false
}

// NextSlot returns the next scheduled window start after now.
func NextSlot(p store.Policy, now time.Time) (time.Time, bool) {
	if p.Days == 0 {
		return time.Time{}, false
	}
	loc, err := Location(p.TimeZone)
	if err != nil {
		return time.Time{}, false
	}
	h, m, err := clock(p.StartTime)
	if err != nil {
		return time.Time{}, false
	}
	local := now.In(loc)
	for i := 0; i <= 8; i++ {
		d := local.AddDate(0, 0, i)
		if p.Days&(1<<int(d.Weekday())) == 0 {
			continue
		}
		if s := slotOn(d, h, m, loc); s.After(now) {
			return s, true
		}
	}
	return time.Time{}, false
}

// Due returns the window a scheduled run should be made for now: the last
// slot, if the policy is enabled, the window has not ended and no run was
// made for it yet.
func Due(p store.Policy, now time.Time) (time.Time, bool) {
	if !p.Enabled {
		return time.Time{}, false
	}
	s, ok := LastSlot(p, now)
	if !ok || s.Unix() <= p.LastSlot {
		return time.Time{}, false
	}
	if now.After(s.Add(time.Duration(p.WindowMinutes) * time.Minute)) {
		return time.Time{}, false // missed (server was down for the whole window)
	}
	return s, true
}

// Describe is a one-line summary: "Sun, Wed 03:00 Europe/Berlin".
func Describe(p store.Policy) string {
	if p.Days == 0 {
		return "manual only"
	}
	var days []string
	for i, n := range DayNames {
		if p.Days&(1<<i) != 0 {
			days = append(days, n)
		}
	}
	tz := p.TimeZone
	if tz == "" {
		tz = "server time (" + time.Local.String() + ")"
	}
	d := strings.Join(days, ", ")
	if p.Days == 127 {
		d = "daily"
	}
	return d + " " + p.StartTime + " " + tz
}
