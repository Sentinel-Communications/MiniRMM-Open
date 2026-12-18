// Package wuctl sets Windows Update to "download, don't install", so that
// only MiniRMM installs updates and restarts the machine (docs/plan.md,
// "Automatic Windows Update: MiniRMM takes over").
//
// It writes the local policy values under
// HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU, after saving
// the values that were there, and puts them back on uninstall. If the
// values change after MiniRMM set them (a domain Group Policy, or someone
// by hand), it does not fight: it reports the conflict instead.
package wuctl

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Wanted are the values MiniRMM sets.
var Wanted = Values{
	"NoAutoUpdate":                  0, // automatic updates on...
	"AUOptions":                     3, // ...download, notify before install
	"NoAutoRebootWithLoggedOnUsers": 1,
}

// Values maps value names to DWORDs. A missing name is a missing value.
type Values map[string]uint32

// saved is the state file: the values before MiniRMM changed them.
type saved struct {
	Original Values `json:"original"`
	Applied  bool   `json:"applied"`
}

func stateFile(stateDir string) string {
	return filepath.Join(stateDir, "windows-update-original.json")
}

// policyStore is the policy key; tests replace it.
type policyStore interface {
	Read() (Values, error)
	Write(v Values) error        // set these values
	Delete(names []string) error // remove these values
}

// Status says whether MiniRMM controls Windows Update on this host.
type Status struct {
	Controlled bool   // the values are MiniRMM's
	Conflict   string // why not, for the host page; "" when controlled or disabled
}

// ensure applies Wanted once and reports conflicts after that.
func ensure(reg policyStore, stateDir string) Status {
	cur, err := reg.Read()
	if err != nil {
		return Status{Conflict: "MiniRMM could not read the Windows Update settings: " + err.Error()}
	}
	if matches(cur) {
		return Status{Controlled: true}
	}
	var s saved
	if b, err := os.ReadFile(stateFile(stateDir)); err == nil && json.Unmarshal(b, &s) == nil && s.Applied {
		return Status{Conflict: api.NoteWUConflict + " (" + diff(cur) +
			"), probably by Group Policy: Windows may install updates or restart on its own schedule. MiniRMM leaves them alone."}
	}
	// First time: save what was there, then set ours.
	s = saved{Original: Values{}, Applied: true}
	for k := range Wanted {
		if v, ok := cur[k]; ok {
			s.Original[k] = v
		}
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(stateFile(stateDir), b, 0o600); err != nil {
		return Status{Conflict: "MiniRMM could not save the Windows Update settings, so it did not change them: " + err.Error()}
	}
	if err := reg.Write(Wanted); err != nil {
		return Status{Conflict: "MiniRMM could not set Windows Update to download only: " + err.Error()}
	}
	return Status{Controlled: true}
}

// restore puts back the values saved before MiniRMM changed them.
func restore(reg policyStore, stateDir string) error {
	b, err := os.ReadFile(stateFile(stateDir))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var s saved
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	var gone []string
	for k := range Wanted {
		if _, ok := s.Original[k]; !ok {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	if len(s.Original) > 0 {
		if err := reg.Write(s.Original); err != nil {
			return err
		}
	}
	if err := reg.Delete(gone); err != nil {
		return err
	}
	return os.Remove(stateFile(stateDir))
}

func matches(cur Values) bool {
	for k, v := range Wanted {
		if c, ok := cur[k]; !ok || c != v {
			return false
		}
	}
	return true
}

func diff(cur Values) string {
	var d []string
	for _, k := range []string{"NoAutoUpdate", "AUOptions", "NoAutoRebootWithLoggedOnUsers"} {
		c, ok := cur[k]
		switch {
		case !ok:
			d = append(d, k+" not set")
		case c != Wanted[k]:
			d = append(d, fmt.Sprintf("%s=%d", k, c))
		}
	}
	return strings.Join(d, ", ")
}
