package health

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// The script goes to the agent's private folder and is run from there, like
// the ones for Windows Update (package patcher), and answers in a file.
//
//go:embed protection.ps1
var protectionScript []byte

// ScriptRunner runs a PowerShell script that writes to the file it gets as
// -Out, and returns what is in it; tests replace it.
type ScriptRunner func(ctx context.Context, script []byte) ([]byte, error)

// PowerShell returns the real ScriptRunner. dir is a private folder.
func PowerShell(dir string) ScriptRunner {
	return func(ctx context.Context, script []byte) ([]byte, error) {
		dir := filepath.Join(dir, "health")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		file, out := filepath.Join(dir, "protection.ps1"), filepath.Join(dir, "protection.json")
		_ = os.Remove(out)
		if err := os.WriteFile(file, script, 0o600); err != nil {
			return nil, err
		}
		msg, err := command.New(ctx, osutil.PowerShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file, "-Out", out).CombinedOutput()
		b, rerr := os.ReadFile(out)
		if rerr == nil {
			return b, nil
		}
		if ctx.Err() != nil {
			return nil, errors.New("PowerShell took too long")
		}
		if err = command.OK(err); err == nil {
			err = rerr
		}
		return nil, fmt.Errorf("PowerShell gave no answer: %w: %s", err, api.Clip(strings.TrimSpace(string(msg)), 300))
	}
}

// Protection reads what protects a Windows machine: antivirus programs and
// the encryption of its drives.
func Protection(ctx context.Context, run ScriptRunner, now time.Time) *api.Protection {
	p := &api.Protection{At: now.UTC()}
	b, err := run(ctx, protectionScript)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	var r struct {
		Defender *struct {
			Mode          string   `json:"mode"`
			Service       bool     `json:"service"`
			Antivirus     bool     `json:"antivirus"`
			Realtime      bool     `json:"realtime"`
			Tamper        bool     `json:"tamper"`
			Definitions   string   `json:"definitions"`
			DefinitionsAt string   `json:"definitionsAt"`
			QuickScan     string   `json:"quickScan"`
			FullScan      string   `json:"fullScan"`
			Threats       []string `json:"threats"`
			ThreatsError  string   `json:"threatsError"`
		} `json:"defender"`
		DefenderError   string `json:"defenderError"`
		DefenderService string `json:"defenderService"` // its state, if Defender doesn't answer
		Center          bool   `json:"center"`
		Others          []struct {
			Name  string `json:"name"`
			State int64  `json:"state"`
		} `json:"others"`
		BitLocker      bool   `json:"bitlocker"`
		BitLockerError string `json:"bitlockerError"`
		SystemDrive    string `json:"systemDrive"`
		Drives         []struct {
			Drive      string `json:"drive"`
			Protection int    `json:"protection"`
			Conversion int    `json:"conversion"`
			Percent    int    `json:"percent"`
			Method     int    `json:"method"`
			Protectors int    `json:"protectors"`
		} `json:"drives"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(string(b), "\ufeff")), &r); err != nil {
		p.Error = "PowerShell's answer is not valid: " + err.Error()
		return p
	}
	stamp := func(s string) time.Time {
		t, _ := time.Parse(time.RFC3339, s)
		if t.Year() < 2001 { // "never" comes as a date long ago
			return time.Time{}
		}
		return t
	}
	switch d := r.Defender; {
	case d != nil:
		p.Defender = &api.Defender{
			On: d.Service && d.Antivirus, Realtime: d.Realtime, Tamper: d.Tamper,
			// "Passive Mode", "SxS Passive Mode" and "EDR Block Mode": another
			// product is in charge, and Defender knows it.
			Passive:     strings.Contains(d.Mode, "Passive") || strings.Contains(d.Mode, "EDR"),
			Definitions: d.Definitions, DefinitionsAt: stamp(d.DefinitionsAt), ScannedAt: stamp(d.QuickScan),
			Threats: d.Threats, ThreatsError: strings.TrimSpace(d.ThreatsError),
		}
		if full := stamp(d.FullScan); full.After(p.Defender.ScannedAt) {
			p.Defender.ScannedAt = full
		}
	case r.DefenderService == "": // not installed
	case r.DefenderService == "Running":
		p.DefenderError = cmp.Or(strings.TrimSpace(r.DefenderError), "no answer")
	default:
		p.Defender = &api.Defender{} // off
	}
	p.OthersKnown = r.Center
	for _, o := range r.Others {
		// Bits of the state as Security Center has them: 0x1000 on, the
		// last byte 0 when the definitions are up to date.
		p.Others = append(p.Others, api.Antivirus{Name: o.Name, On: o.State&0xF000 == 0x1000, Current: o.State&0xFF == 0})
	}
	p.DrivesKnown, p.DrivesError = r.BitLocker, strings.TrimSpace(r.BitLockerError)
	for _, d := range r.Drives {
		p.Drives = append(p.Drives, api.DriveProtection{Drive: d.Drive, System: strings.EqualFold(d.Drive, r.SystemDrive),
			State: driveState(d.Protection, d.Conversion, d.Protectors), Percent: d.Percent, Method: encryptionMethod(d.Method)})
	}
	return p
}

func lastPath(dir string) string { return filepath.Join(dir, "health", "last.json") }

// LastProtection returns the reading that SaveProtection saved last, or nil.
func LastProtection(dir string) *api.Protection {
	b, err := os.ReadFile(lastPath(dir))
	if err != nil {
		return nil
	}
	var p api.Protection
	if json.Unmarshal(b, &p) != nil || p.At.IsZero() {
		return nil
	}
	return &p
}

// SaveProtection keeps a reading for the next start.
func SaveProtection(dir string, p *api.Protection) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	path := lastPath(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// driveState puts Windows' states together: is it encrypted, and does that
// protect it.
func driveState(protection, conversion, protectors int) string {
	switch conversion {
	case 0:
		return api.DriveOff
	case 2, 4:
		return api.DriveEncrypting
	case 3, 5:
		return api.DriveDecrypting
	}
	switch {
	case protection == 2:
		return api.DriveLocked
	case protection == 1:
		return api.DriveOn
	case conversion != 1:
		return api.DriveOff
	case protectors == 0:
		// Windows encrypts new machines by itself, and starts to protect
		// them when it has put the recovery key in someone's account.
		return api.DriveWaiting
	}
	return api.DriveSuspended
}

func encryptionMethod(m int) string {
	switch m {
	case 1, 2:
		return "AES with diffuser"
	case 3:
		return "AES 128"
	case 4:
		return "AES 256"
	case 5:
		return "by the disk itself"
	case 6:
		return "XTS-AES 128"
	case 7:
		return "XTS-AES 256"
	}
	return ""
}

// ProtectionEvery is how long a reading is good for: when something isn't
// as it should be, the next one shows whether that lasts.
func ProtectionEvery(p *api.Protection) time.Duration {
	ok, known := p.Guarded()
	switch d := p.Defender; {
	case known && !ok, d != nil && len(d.Threats) > 0:
		return 10 * time.Minute
	case p.Error != "", p.DefenderError != "", p.DrivesError != "", d != nil && d.ThreatsError != "":
		return 30 * time.Minute
	}
	return time.Hour
}
