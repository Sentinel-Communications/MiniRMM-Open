package facts

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// The parsing behind the Windows facts lives here, outside the windows
// build tag, so it is tested on every platform.

// ParseSMBIOSUUID returns the system UUID (SMBIOS type 1) from a raw
// firmware table as GetSystemFirmwareTable('RSMB') returns it: a 8-byte
// header (calling method, major, minor, DMI revision, table length), then
// the structures. "" if it is missing, unset (all 00) or invalid (all FF).
//
// From SMBIOS 2.6 the first three fields are little-endian, which is how
// Linux prints /sys/class/dmi/id/product_uuid and how Proxmox writes the
// smbios1 uuid, so a VM maps to its guest the same way on both systems.
func ParseSMBIOSUUID(raw []byte) string {
	if len(raw) < 8 {
		return ""
	}
	major, minor := raw[1], raw[2]
	t := raw[8:]
	if n := binary.LittleEndian.Uint32(raw[4:8]); uint64(n) < uint64(len(t)) {
		t = t[:n]
	}
	for len(t) >= 4 {
		typ, l := t[0], int(t[1])
		if l < 4 || l > len(t) {
			return ""
		}
		if typ == 1 && l >= 0x18 {
			return formatUUID(t[8:24], major > 2 || (major == 2 && minor >= 6))
		}
		if typ == 127 {
			return ""
		}
		// Skip the formatted area, then the string set, which ends in
		// two NULs (also when the structure has no strings).
		rest := t[l:]
		end := strings.Index(string(rest), "\x00\x00")
		if end < 0 {
			return ""
		}
		t = rest[end+2:]
	}
	return ""
}

func formatUUID(u []byte, littleEndian bool) string {
	zero, ff := true, true
	for _, b := range u {
		zero = zero && b == 0
		ff = ff && b == 0xff
	}
	if zero || ff {
		return ""
	}
	b := append([]byte(nil), u...)
	if littleEndian {
		b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
		b[4], b[5] = b[5], b[4]
		b[6], b[7] = b[7], b[6]
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// WindowsPretty is the name shown for a Windows host, from the registry's
// ProductName, DisplayVersion and InstallationType and the build number.
// Windows 11 still says "Windows 10" in ProductName; build 22000 and later
// on a client is Windows 11.
func WindowsPretty(product, displayVersion, installType string, build int) string {
	p := strings.TrimSpace(product)
	if p == "" {
		p = "Windows"
	}
	if build >= 22000 && !strings.EqualFold(installType, "Server") && strings.HasPrefix(p, "Windows 10") {
		p = "Windows 11" + strings.TrimPrefix(p, "Windows 10")
	}
	if dv := strings.TrimSpace(displayVersion); dv != "" {
		p += " " + dv
	}
	return p
}

// WindowsVirt names the hypervisor from the BIOS manufacturer and product
// the registry reports, in systemd-detect-virt's words; "" if none is
// recognised (which may also be a physical machine).
func WindowsVirt(manufacturer, product string) string {
	m, p := strings.ToLower(manufacturer), strings.ToLower(product)
	switch {
	case strings.Contains(m, "qemu") || strings.Contains(p, "qemu") || strings.Contains(p, "kvm"):
		return "kvm"
	case strings.Contains(m, "vmware"):
		return "vmware"
	case strings.Contains(m, "microsoft") && strings.Contains(p, "virtual"):
		return "microsoft"
	case strings.Contains(m, "xen") || strings.Contains(p, "hvm domu"):
		return "xen"
	case strings.Contains(m, "innotek") || strings.Contains(p, "virtualbox"):
		return "oracle"
	}
	return ""
}

// ethernetMACs keeps 6-byte, non-zero addresses: Windows lists tunnel
// adapters (Teredo, IP-HTTPS) with 8-byte or all-zero ones, which would
// only add noise to guest mapping.
func ethernetMACs(macs []string) []string {
	var out []string
	for _, m := range macs {
		if len(m) == 17 && m != "00:00:00:00:00:00" {
			out = append(out, m)
		}
	}
	return out
}

// winAddr is one address of a Windows network adapter, with what
// GetAdaptersAddresses says about it.
type winAddr struct {
	IP          net.IP
	Random      bool // the suffix was generated randomly (IpSuffixOriginRandom)
	DNSEligible bool // IP_ADAPTER_ADDRESS_DNS_ELIGIBLE: registered in DNS
	Preferred   bool // DAD state "preferred", not deprecated or tentative
}

// keepAddr drops what only clutters the host page: loopback and
// link-local addresses, deprecated ones, and IPv6 privacy ("temporary")
// addresses, which Windows creates every day and keeps for a week. Those
// have a random suffix and are never registered in DNS; the stable public
// address is.
func keepAddr(a winAddr) bool {
	ip := a.IP
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	if ip.To4() != nil {
		return true
	}
	return a.Preferred && !(a.Random && !a.DNSEligible)
}

// WinService is what decides whether a Windows service counts as failed.
type WinService struct {
	AutoStart bool // SERVICE_AUTO_START
	Delayed   bool // delayed auto-start
	Trigger   bool // started on a trigger
	Stopped   bool
	ExitCode  uint32 // Win32 exit code; ERROR_SERVICE_SPECIFIC_ERROR counts too
}

// WinServiceFailed: a service meant to run from boot that stopped with an
// error. Services started on a trigger come and go, and delayed ones are
// given 15 minutes after boot.
func WinServiceFailed(s WinService, uptimeSec int64) bool {
	if !s.AutoStart || s.Trigger || !s.Stopped || s.ExitCode == 0 {
		return false
	}
	return !s.Delayed || uptimeSec > 15*60
}

// ParseSMBIOSSerial reads the system serial number from a raw SMBIOS
// table (type 1, the string at offset 7); "" when missing or a filler
// such as "To be filled by O.E.M.".
func ParseSMBIOSSerial(raw []byte) string {
	if len(raw) < 8 {
		return ""
	}
	t := raw[8:]
	if n := binary.LittleEndian.Uint32(raw[4:8]); uint64(n) < uint64(len(t)) {
		t = t[:n]
	}
	for len(t) >= 4 {
		typ, l := t[0], int(t[1])
		if l < 4 || l > len(t) || typ == 127 {
			return ""
		}
		rest := t[l:]
		end := strings.Index(string(rest), "\x00\x00")
		if end < 0 {
			return ""
		}
		if typ == 1 && l > 7 {
			idx := int(t[7])
			strs := strings.Split(string(rest[:end]), "\x00")
			if idx < 1 || idx > len(strs) {
				return ""
			}
			return CleanSerial(strs[idx-1])
		}
		t = rest[end+2:]
	}
	return ""
}

// CleanSerial drops the fillers firmware puts where there is no serial.
func CleanSerial(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "to be filled by o.e.m.", "default string", "system serial number", "not specified", "0", "none", "n/a", "123456789":
		return ""
	}
	return s
}
