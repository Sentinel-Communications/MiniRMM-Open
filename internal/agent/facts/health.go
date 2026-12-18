package facts

import (
	"sort"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// realFS are the filesystems worth watching; pseudo and network
// filesystems are left out.
var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "bcachefs": true}

// maxDisks is the most filesystems a host reports.
const maxDisks = 32

// Mount is one line of /proc/self/mountinfo that may be reported.
type Mount struct {
	Dev, Point, FS, Source string
	whole                  bool // the filesystem's root is mounted here, not a subfolder
}

// ParseMountinfo picks the real filesystems from /proc/self/mountinfo,
// one per device (bind mounts and snapshots of the same device appear
// once: where the whole filesystem is mounted, else at the shortest mount
// point). ZFS reports only "/" and pool roots:
// a Proxmox node mounts a dataset per container.
func ParseMountinfo(text string) []Mount {
	byDev := map[string]Mount{}
	for _, line := range strings.Split(text, "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		a, b := strings.Fields(pre), strings.Fields(post)
		if len(a) < 5 || len(b) < 2 {
			continue
		}
		m := Mount{Dev: a[2], Point: unescapeMount(a[4]), FS: b[0], Source: unescapeMount(b[1]), whole: a[3] == "/"}
		if !realFS[m.FS] || hasAnyPrefix(m.Point, "/proc", "/sys", "/dev", "/run", "/snap/") {
			continue
		}
		if m.FS == "zfs" {
			m.Dev = m.Source // datasets of one pool share no device number
			if m.Point != "/" && strings.Contains(m.Source, "/") {
				continue
			}
		}
		if old, seen := byDev[m.Dev]; !seen || m.whole && !old.whole || m.whole == old.whole && len(m.Point) < len(old.Point) {
			byDev[m.Dev] = m
		}
	}
	out := make([]Mount, 0, len(byDev))
	for _, m := range byDev {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Point < out[j].Point })
	if len(out) > maxDisks {
		out = out[:maxDisks]
	}
	return out
}

// unescapeMount decodes the octal escapes mountinfo uses for spaces and
// the like.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ParseFailedUnits reads `systemctl --failed --no-legend --plain`.
func ParseFailedUnits(out string) []string {
	var units []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimLeft(line, "●* "))
		if len(f) > 0 && strings.Contains(f[0], ".") {
			units = append(units, f[0])
		}
	}
	sort.Strings(units)
	return units
}

// SortDisks orders disks by mount point.
func SortDisks(d []api.DiskUse) {
	sort.Slice(d, func(i, j int) bool { return d[i].Mount < d[j].Mount })
}
