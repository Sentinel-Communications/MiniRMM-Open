package facts

import (
	"net"
	"testing"
)

// smbios builds a raw RSMB table: header, then the given structures.
func smbios(major, minor byte, structs ...[]byte) []byte {
	var t []byte
	for _, s := range structs {
		t = append(t, s...)
	}
	h := []byte{0, major, minor, 0, byte(len(t)), byte(len(t) >> 8), 0, 0}
	return append(h, t...)
}

// type1 is a system information structure with the given UUID bytes and
// two strings.
func type1(uuid []byte) []byte {
	s := []byte{1, 0x1b, 1, 0, 1, 2, 0, 0}
	s = append(s, uuid...)
	s = append(s, 6, 0, 0) // wake-up type, SKU, family
	return append(s, []byte("QEMU\x00Standard PC\x00\x00")...)
}

func TestParseSMBIOSUUID(t *testing.T) {
	raw := []byte{0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44}
	bios := append([]byte{0, 0x18, 0, 0}, make([]byte, 0x14)...) // type 0, no strings
	bios = append(bios, 0, 0)
	end := []byte{127, 4, 0xff, 0xfe, 0, 0}
	for _, c := range []struct {
		name string
		raw  []byte
		want string
	}{
		{"2.8, after a BIOS structure", smbios(2, 8, bios, type1(raw), end), "12345678-1234-5678-9abc-def011223344"},
		{"3.0", smbios(3, 0, type1(raw), end), "12345678-1234-5678-9abc-def011223344"},
		{"2.4 is big-endian", smbios(2, 4, type1(raw), end), "78563412-3412-7856-9abc-def011223344"},
		{"unset", smbios(3, 0, type1(make([]byte, 16)), end), ""},
		{"no type 1", smbios(3, 0, bios, end), ""},
		{"truncated", smbios(3, 0, type1(raw)[:12]), ""},
		{"empty", nil, ""},
	} {
		if got := ParseSMBIOSUUID(c.raw); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	ff := make([]byte, 16)
	for i := range ff {
		ff[i] = 0xff
	}
	if got := ParseSMBIOSUUID(smbios(3, 0, type1(ff), end)); got != "" {
		t.Errorf("all FF: %q", got)
	}
}

func FuzzParseSMBIOSUUID(f *testing.F) {
	f.Add(smbios(3, 0, type1(make([]byte, 16))))
	f.Add([]byte{0, 3, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 2})
	f.Fuzz(func(t *testing.T, b []byte) { _ = ParseSMBIOSUUID(b) })
}

func TestWindowsPretty(t *testing.T) {
	for _, c := range []struct {
		product, dv, typ string
		build            int
		want             string
	}{
		{"Windows 10 Pro", "24H2", "Client", 26100, "Windows 11 Pro 24H2"},
		{"Windows 10 Enterprise", "22H2", "Client", 19045, "Windows 10 Enterprise 22H2"},
		{"Windows Server 2022 Standard", "21H2", "Server", 20348, "Windows Server 2022 Standard 21H2"},
		{"Windows Server 2025 Datacenter", "24H2", "Server", 26100, "Windows Server 2025 Datacenter 24H2"},
		{"Windows Server 2019 Standard", "", "Server", 17763, "Windows Server 2019 Standard"},
		{"", "", "", 0, "Windows"},
	} {
		if got := WindowsPretty(c.product, c.dv, c.typ, c.build); got != c.want {
			t.Errorf("%q: got %q, want %q", c.product, got, c.want)
		}
	}
}

func TestWindowsVirtAndMACs(t *testing.T) {
	if v := WindowsVirt("QEMU", "Standard PC (Q35 + ICH9, 2009)"); v != "kvm" {
		t.Errorf("proxmox: %q", v)
	}
	if v := WindowsVirt("Dell Inc.", "PowerEdge R740"); v != "" {
		t.Errorf("physical: %q", v)
	}
	got := ethernetMACs([]string{"bc:24:11:aa:bb:cc", "00:00:00:00:00:00:00:e0", "00:00:00:00:00:00"})
	if len(got) != 1 || got[0] != "bc:24:11:aa:bb:cc" {
		t.Errorf("macs: %v", got)
	}
}

func TestKeepAddr(t *testing.T) {
	ip := net.ParseIP
	for _, c := range []struct {
		a    winAddr
		keep bool
	}{
		{winAddr{IP: ip("192.168.1.50"), Preferred: true}, true},
		{winAddr{IP: ip("192.168.1.50")}, true},                                                                              // IPv4 is kept as Windows reports it
		{winAddr{IP: ip("2600:4040:778f:4650:e4e8:47a5:c63d:2cc1"), Random: true, DNSEligible: true, Preferred: true}, true}, // the public one
		{winAddr{IP: ip("2600:4040:778f:4650:184e:cb45:75c5:adc"), Random: true, Preferred: true}, false},                    // temporary
		{winAddr{IP: ip("2600:4040:778f:4650:21eb:dc99:bf1d:8b00"), Random: true, DNSEligible: true}, false},                 // deprecated
		{winAddr{IP: ip("fd43:6822:50:0:c427:1921:662a:e829"), Random: true, DNSEligible: true, Preferred: true}, true},
		{winAddr{IP: ip("fe80::1"), Preferred: true}, false},
		{winAddr{IP: ip("127.0.0.1"), Preferred: true}, false},
		{winAddr{IP: ip("2001:db8::5"), Preferred: true}, true}, // DHCPv6 or manual
	} {
		if got := keepAddr(c.a); got != c.keep {
			t.Errorf("%v: keep %v, want %v", c.a, got, c.keep)
		}
	}
}
