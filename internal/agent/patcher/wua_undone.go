package patcher

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// An update that needs a restart counts as installed before the restart
// that finishes it. If Windows can't finish it, it undoes the update while
// starting and offers it again, and nothing says so: the patch job was
// "done", and the update is simply pending once more.
//
// Two sources tell: the agent's own record of what it installed and on
// which boot, and Windows' update history, which also has the error code
// and knows updates installed before this record existed.

// wuaAwaiting is an update the agent installed that a restart finishes.
type wuaAwaiting struct {
	ID    string `json:"id"`
	Rev   int    `json:"rev"`
	Title string `json:"title"`
	Boot  string `json:"boot"` // the boot it was installed on
}

// wuaHistory is one entry of Windows' update history, newest first.
type wuaHistory struct {
	Date    string `json:"date"`   // UTC, "2006-01-02 15:04"
	Op      int    `json:"op"`     // 1 install, 2 uninstall
	Result  int    `json:"result"` // OperationResultCode
	HResult string `json:"hresult"`
}

func (w *Wua) bootID() string {
	if w.env.BootID == nil {
		return ""
	}
	return w.env.BootID()
}

func awaitingPath(dir string) string { return filepath.Join(dir, "awaiting-restart.json") }

func loadAwaiting(dir string) []wuaAwaiting {
	var l []wuaAwaiting
	if b, err := os.ReadFile(awaitingPath(dir)); err == nil {
		_ = json.Unmarshal(b, &l) // unreadable: start over
	}
	return l
}

func saveAwaiting(dir string, l []wuaAwaiting) error {
	if len(l) == 0 {
		if err := os.Remove(awaitingPath(dir)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	tmp := awaitingPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, awaitingPath(dir))
}

// recordAwaiting remembers the installed updates that a restart finishes.
func (w *Wua) recordAwaiting(dir string, r *wuaInstallResult) error {
	boot := w.bootID()
	if boot == "" {
		return nil // can't tell a restart from none
	}
	l := loadAwaiting(dir)
	for _, it := range r.Items {
		if it.Result != 2 || it.Phase != "install" || !it.Reboot {
			continue
		}
		kept := l[:0]
		for _, a := range l {
			if !strings.EqualFold(a.ID, it.ID) {
				kept = append(kept, a)
			}
		}
		l = append(kept, wuaAwaiting{ID: strings.ToLower(it.ID), Rev: it.Rev, Title: it.Title, Boot: boot})
	}
	return saveAwaiting(dir, l)
}

// undone returns the IDs of updates that a restart should have finished
// and that Windows offers again, and forgets the ones that are done.
func (w *Wua) undone(dir string, o *wuaOutput) map[string]bool {
	l := loadAwaiting(dir)
	if len(l) == 0 {
		return nil
	}
	offered := map[string]wuaUpdate{}
	for _, u := range o.Updates {
		offered[strings.ToLower(u.ID)] = u
	}
	boot, out := w.bootID(), map[string]bool{}
	var kept []wuaAwaiting
	for _, a := range l {
		u, ok := offered[a.ID]
		switch {
		case boot == "" || a.Boot == boot: // not restarted yet
			kept = append(kept, a)
		case !ok || u.Rev != a.Rev: // finished, or replaced by a newer revision
		case u.InstalledPendingReboot:
			kept = append(kept, a)
		default:
			out[a.ID] = true
			kept = append(kept, a)
		}
	}
	if len(kept) != len(l) {
		_ = saveAwaiting(dir, kept) // only a record: the next scan tries again
	}
	return out
}

// attemptNotes says which pending updates were undone by a restart or
// failed the last time. Drivers, previews and definitions are left out.
func (o *wuaOutput) attemptNotes(undone map[string]bool) []string {
	var n []string
	for _, u := range o.Updates {
		if ch := u.channel(); u.Hidden || u.InstalledPendingReboot || ch != api.ChannelSecurity && ch != api.ChannelUpdate {
			continue
		}
		installed, failed := "", wuaHistory{}
		for i, h := range u.History { // newest first
			if h.Op != 1 {
				break // uninstalled on purpose: older entries don't matter
			}
			if i == 0 && (h.Result == 4 || h.Result == 5) {
				failed = h
			}
			if h.Result == 2 || h.Result == 3 {
				installed = h.Date
				break
			}
		}
		var s string
		switch {
		case undone[strings.ToLower(u.ID)]:
			s = u.name() + " was installed, but Windows undid it during the restart: it is pending again"
		case installed != "":
			s = u.name() + " was installed on " + installed + " UTC, but is pending again: Windows most likely undid it during a restart"
		case failed.Date != "":
			s = u.name() + " failed to install on " + failed.Date + " UTC" + failed.code()
			n = append(n, s)
			continue
		default:
			continue
		}
		if strings.Trim(o.Build, ".") != "" { // "." when it can't be read
			s += " (Windows is on build " + o.Build + ")"
		}
		if failed.Date != "" {
			s += fmt.Sprintf(". The last attempt, on %s UTC, failed%s", failed.Date, failed.code())
		}
		n = append(n, s)
	}
	return n
}

func (h wuaHistory) code() string {
	if h.HResult == "" {
		return ""
	}
	return " with " + h.HResult + wuaHint(h.HResult)
}
