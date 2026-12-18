package facts

import (
	"reflect"
	"testing"
)

func TestParseMountinfo(t *testing.T) {
	text := `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:5 / /proc rw - proc proc rw
24 22 8:2 / /data\040disk rw - xfs /dev/sda2 rw
25 22 8:2 /sub /srv/bind rw - xfs /dev/sda2 rw
26 22 8:3 / /boot/efi rw - vfat /dev/sda3 rw
27 22 0:40 / /mnt/nas rw - nfs4 nas:/export rw
28 22 0:41 / /rpool rw - zfs rpool rw
29 22 0:42 / /rpool/data/subvol-101-disk-0 rw - zfs rpool/data/subvol-101-disk-0 rw
30 22 0:43 / /run/user/0 rw - tmpfs tmpfs rw
31 22 7:0 / /snap/core/1 ro - squashfs /dev/loop0 ro
32 22 8:4 / /dev/shm2 rw - ext4 /dev/sda4 rw
garbage`
	var got []string
	for _, m := range ParseMountinfo(text) {
		got = append(got, m.Point+" "+m.FS)
	}
	want := []string{"/ ext4", "/boot/efi vfat", "/data disk xfs", "/rpool zfs"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if ms := ParseMountinfo(`1 0 0:1 / / rw - zfs rpool/ROOT/pve-1 rw`); len(ms) != 1 || ms[0].Point != "/" {
		t.Errorf("a ZFS root: %+v", ms)
	}
}

func TestParseFailedUnits(t *testing.T) {
	out := "● nginx.service loaded failed failed A high performance web server\nsmartd.service loaded failed failed Self Monitoring\n\n"
	if got := ParseFailedUnits(out); !reflect.DeepEqual(got, []string{"nginx.service", "smartd.service"}) {
		t.Errorf("%q", got)
	}
	if got := ParseFailedUnits("0 loaded units listed.\n"); got != nil {
		t.Errorf("none: %q", got)
	}
}

func TestWinServiceFailed(t *testing.T) {
	for _, c := range []struct {
		s      WinService
		uptime int64
		want   bool
	}{
		{WinService{AutoStart: true, Stopped: true, ExitCode: 1067}, 60, true},
		{WinService{AutoStart: true, Stopped: true}, 60, false},                             // stopped cleanly
		{WinService{AutoStart: true, Stopped: false, ExitCode: 1}, 60, false},               // running
		{WinService{AutoStart: false, Stopped: true, ExitCode: 1}, 60, false},               // manual
		{WinService{AutoStart: true, Trigger: true, Stopped: true, ExitCode: 1}, 60, false}, // trigger
		{WinService{AutoStart: true, Delayed: true, Stopped: true, ExitCode: 1}, 60, false},
		{WinService{AutoStart: true, Delayed: true, Stopped: true, ExitCode: 1}, 3600, true},
	} {
		if got := WinServiceFailed(c.s, c.uptime); got != c.want {
			t.Errorf("%+v at %ds: %v", c.s, c.uptime, got)
		}
	}
}

func TestParseSMBIOSSerial(t *testing.T) {
	withSerial := func(strs string) []byte {
		s := []byte{1, 0x1b, 1, 0, 1, 2, 0, 3}
		s = append(s, make([]byte, 16)...)
		s = append(s, 6, 0, 0)
		return append(s, []byte(strs)...)
	}
	end := []byte{127, 4, 0xff, 0xfe, 0, 0}
	for _, c := range []struct {
		name, want string
		raw        []byte
	}{
		{"serial", "ABC123", smbios(3, 0, withSerial("Dell Inc.\x00OptiPlex\x00 ABC123 \x00\x00"), end)},
		{"filler", "", smbios(3, 0, withSerial("x\x00y\x00To Be Filled By O.E.M.\x00\x00"), end)},
		{"index past the strings", "", smbios(3, 0, withSerial("x\x00y\x00\x00"), end)},
		{"no serial index", "", smbios(3, 0, type1(make([]byte, 16)), end)},
		{"truncated", "", smbios(3, 0, withSerial("Dell\x00Opti"))},
		{"empty", "", nil},
	} {
		if got := ParseSMBIOSSerial(c.raw); got != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

func FuzzParseSMBIOSSerial(f *testing.F) {
	f.Add(smbios(3, 0, type1(make([]byte, 16))))
	f.Fuzz(func(t *testing.T, b []byte) { _ = ParseSMBIOSSerial(b) })
}
