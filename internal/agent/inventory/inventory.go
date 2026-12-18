// Package inventory collects a host's hardware and installed software
// (milestone 20). It is read once a day and when the server asks.
package inventory

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Every is how often the agent sends its inventory on its own.
const Every = 24 * time.Hour

// Collect reads the inventory. A missing software list is reported in
// Error, never fails the whole.
func Collect(ctx context.Context) api.Inventory {
	inv := api.Inventory{CollectedAt: time.Now().UTC(), Hardware: hardware()}
	var err error
	inv.Manager, inv.Software, err = software(ctx)
	if err != nil {
		inv.Error = err.Error()
	}
	Trim(&inv)
	return inv
}

// Trim sorts the software list and keeps it within the protocol's limits.
func Trim(inv *api.Inventory) {
	sort.Slice(inv.Software, func(i, j int) bool {
		a, b := strings.ToLower(inv.Software[i].Name), strings.ToLower(inv.Software[j].Name)
		if a != b {
			return a < b
		}
		return inv.Software[i].Version < inv.Software[j].Version
	})
	if len(inv.Software) > api.MaxSoftware {
		inv.Software = inv.Software[:api.MaxSoftware]
	}
	for i := range inv.Software {
		s := &inv.Software[i]
		s.Name, s.Version, s.Publisher = cut(s.Name, 200), cut(s.Version, 100), cut(s.Publisher, 200)
	}
}

func cut(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// Hash identifies an inventory's content (not when it was read), so an
// unchanged one need not be sent again.
func Hash(inv api.Inventory) string {
	inv.CollectedAt = time.Time{}
	b, _ := json.Marshal(inv)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// State is what was last sent, kept in the state directory.
type State struct {
	SentAt time.Time `json:"sent_at"`
	Hash   string    `json:"hash"`
}

func statePath(dir string) string { return filepath.Join(dir, "inventory.json") }

// LoadState reads the state; a missing or broken file means nothing was sent.
func LoadState(dir string) State {
	var s State
	if b, err := os.ReadFile(statePath(dir)); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// SaveState writes the state.
func SaveState(dir string, s State) error {
	b, _ := json.Marshal(s)
	tmp := statePath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath(dir))
}

// Due reports whether an inventory should be sent now.
func (s State) Due(now time.Time) bool {
	return s.SentAt.IsZero() || now.Sub(s.SentAt) >= Every || now.Before(s.SentAt)
}

// ParseDpkg reads dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n'.
func ParseDpkg(out string) []api.Software {
	var s []api.Software
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) >= 3 && strings.HasPrefix(f[2], "ii") {
			s = append(s, api.Software{Name: f[0], Version: f[1]})
		}
	}
	return s
}

// ParseRPM reads rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'.
func ParseRPM(out string) []api.Software {
	var s []api.Software
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) >= 2 && f[0] != "" && f[0] != "gpg-pubkey" {
			sw := api.Software{Name: f[0], Version: f[1]}
			if len(f) > 2 && f[2] != "(none)" {
				sw.Publisher = f[2]
			}
			s = append(s, sw)
		}
	}
	return s
}

// ParseApk reads apk info -v: name-version-rN per line.
func ParseApk(out string) []api.Software {
	var s []api.Software
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		r := strings.LastIndex(line, "-")
		if r <= 0 {
			continue
		}
		v := strings.LastIndex(line[:r], "-")
		if v <= 0 {
			continue
		}
		s = append(s, api.Software{Name: line[:v], Version: line[v+1:]})
	}
	return s
}

// cpuModel is "model name" on x86 and "Model" or "Hardware" on ARM.
func cpuModel(s string) string {
	var alt string
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "model name":
			return strings.TrimSpace(v)
		case "Model", "Hardware":
			if alt == "" {
				alt = strings.TrimSpace(v)
			}
		}
	}
	return alt
}
