// Package health reads disk health (SMART) with smartctl on physical
// Linux machines.
package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Runner runs smartctl with arguments and returns its output and exit
// code; tests replace it.
type Runner func(ctx context.Context, args ...string) (out []byte, code int, err error)

// System runs the real smartctl. smartctl's exit code is a bit mask that
// is also set for disks in trouble, so a non-zero code is not an error.
func System(ctx context.Context, args ...string) ([]byte, int, error) {
	path, err := exec.LookPath("smartctl")
	if err != nil {
		return nil, 0, errNoSmartctl
	}
	out, err := command.New(ctx, path, args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	return out, 0, command.OK(err)
}

var errNoSmartctl = errors.New("smartctl is not installed (package smartmontools)")

// maxDisks is the most disks read in one go.
const maxDisks = 32

// Read reads every disk smartctl finds.
func Read(ctx context.Context, run Runner, now time.Time) api.SMARTReport {
	rep := api.SMARTReport{At: now.UTC()}
	out, _, err := run(ctx, "--scan", "-j")
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	var scan struct {
		Devices []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(out, &scan); err != nil {
		rep.Error = "smartctl --scan: " + err.Error() + " (smartmontools 7 or later is needed)"
		return rep
	}
	seen := map[string]bool{}
	for _, d := range scan.Devices {
		if len(rep.Disks) == maxDisks {
			break
		}
		out, code, err := run(ctx, "-j", "-i", "-H", "-A", "-d", d.Type, d.Name)
		disk := ParseDisk(d.Name, out, code)
		if err != nil {
			disk.Note = err.Error()
		}
		// The same disk may be found twice (through a RAID controller and
		// directly); the serial tells.
		if disk.Serial != "" {
			if seen[disk.Serial] {
				continue
			}
			seen[disk.Serial] = true
		}
		rep.Disks = append(rep.Disks, disk)
	}
	return rep
}

// ParseDisk reads one disk's smartctl -j -i -H -A output.
func ParseDisk(dev string, out []byte, code int) api.SMARTDisk {
	d := api.SMARTDisk{Device: dev, Reallocated: -1, Pending: -1, MediaErrors: -1, WearPct: -1}
	var j struct {
		Model       string `json:"model_name"`
		Serial      string `json:"serial_number"`
		SmartStatus *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temperature struct {
			Current int `json:"current"`
		} `json:"temperature"`
		ATA struct {
			Table []struct {
				ID  int `json:"id"`
				Raw struct {
					Value int64 `json:"value"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		NVMe *struct {
			PercentageUsed int   `json:"percentage_used"`
			MediaErrors    int64 `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
		Smartctl struct {
			Messages []struct {
				String   string `json:"string"`
				Severity string `json:"severity"`
			} `json:"messages"`
		} `json:"smartctl"`
	}
	if err := json.Unmarshal(out, &j); err != nil {
		d.Note = "unreadable smartctl output"
		return d
	}
	d.Model, d.Serial, d.TempC = strings.TrimSpace(j.Model), strings.TrimSpace(j.Serial), j.Temperature.Current
	for _, a := range j.ATA.Table {
		switch a.ID {
		case 5:
			d.Reallocated = a.Raw.Value
		case 197:
			d.Pending = a.Raw.Value
		}
	}
	if j.NVMe != nil {
		d.WearPct, d.MediaErrors = j.NVMe.PercentageUsed, j.NVMe.MediaErrors
	}
	switch {
	case j.SmartStatus != nil:
		d.Passed = j.SmartStatus.Passed
	case code&(1<<3) != 0: // bit 3: "DISK FAILING"
		d.Passed = false
	default:
		d.Passed = true
		var msgs []string
		for _, m := range j.Smartctl.Messages {
			msgs = append(msgs, m.String)
		}
		d.Note = "no SMART result"
		if len(msgs) > 0 {
			d.Note += ": " + strings.Join(msgs, "; ")
		}
	}
	if code&3 != 0 && d.Note == "" { // bits 0-1: the command or the device failed
		d.Note = fmt.Sprintf("smartctl exit code %d", code)
	}
	return d
}
