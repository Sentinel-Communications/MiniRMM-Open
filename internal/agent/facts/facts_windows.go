//go:build windows

package facts

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetFirmwareTable     = kernel32.NewProc("GetSystemFirmwareTable")
)

// Collect gathers facts. Fields that cannot be read are left empty; the
// function never fails.
func Collect(agentVersion string) api.Facts {
	f := api.Facts{
		AgentVersion: agentVersion,
		Arch:         runtime.GOARCH,
		Role:         api.RoleGuest,
		OSID:         "windows",
	}
	f.Hostname, _ = os.Hostname()
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		major, _, _ := k.GetIntegerValue("CurrentMajorVersionNumber")
		minor, _, _ := k.GetIntegerValue("CurrentMinorVersionNumber")
		buildS, _, _ := k.GetStringValue("CurrentBuildNumber")
		ubr, _, _ := k.GetIntegerValue("UBR")
		product, _, _ := k.GetStringValue("ProductName")
		dv, _, _ := k.GetStringValue("DisplayVersion")
		itype, _, _ := k.GetStringValue("InstallationType")
		k.Close()
		build, _ := strconv.Atoi(buildS)
		if major == 0 { // before Windows 10 these values don't exist
			major = 6
		}
		f.OSVersion = fmt.Sprintf("%d.%d.%d", major, minor, build)
		f.Kernel = fmt.Sprintf("%s.%d", f.OSVersion, ubr)
		f.OSPretty = WindowsPretty(product, dv, itype, build)
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		g, _, _ := k.GetStringValue("MachineGuid")
		k.Close()
		f.MachineID = strings.ToLower(strings.ReplaceAll(g, "-", ""))
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE); err == nil {
		m, _, _ := k.GetStringValue("SystemManufacturer")
		p, _, _ := k.GetStringValue("SystemProductName")
		k.Close()
		f.Virt = WindowsVirt(m, p)
	}
	f.SMBIOSUUID = ParseSMBIOSUUID(firmwareTable())
	f.IPs, f.MACs = adapters()
	if f.IPs == nil && f.MACs == nil { // GetAdaptersAddresses failed
		var macs []string
		f.IPs, macs = interfaces()
		f.MACs = ethernetMACs(macs)
	}
	f.UptimeSec = uptimeSec()
	// Windows has no load average; the dashboard shows a dash for it.
	f.MemTotalKB, f.MemAvailKB = memory()
	f.DiskTotalKB, f.DiskAvailKB = systemDisk()
	f.CPUs = runtime.NumCPU()
	f.Disks = fixedDrives()
	f.ServicesKnown, f.FailedServices = failedServices(f.UptimeSec)
	f.AgentTime = time.Now().UTC()
	return f
}

// IsPVEHost is always false: Proxmox nodes run Linux.
func IsPVEHost() bool { return false }

// InContainer is always false on Windows.
func InContainer() bool { return false }

func uptimeSec() int64 { return int64(osutil.SinceBoot() / time.Second) }

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys, AvailPhys uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memory() (total, avail int64) {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return 0, 0
	}
	return int64(m.TotalPhys / 1024), int64(m.AvailPhys / 1024)
}

// systemDisk is the Windows drive (C:), the counterpart of / on Linux.
func systemDisk() (total, avail int64) {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	p, err := windows.UTF16PtrFromString(drive + `\`)
	if err != nil {
		return 0, 0
	}
	var free, tot, totFree uint64
	if windows.GetDiskFreeSpaceEx(p, &free, &tot, &totFree) != nil {
		return 0, 0
	}
	return int64(tot / 1024), int64(free / 1024)
}

// firmwareTable returns the raw SMBIOS table ('RSMB'), or nil.
func firmwareTable() []byte {
	const rsmb = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
	n, _, _ := procGetFirmwareTable.Call(rsmb, 0, 0, 0)
	if n == 0 || n > 1<<20 {
		return nil
	}
	buf := make([]byte, n)
	if r, _, _ := procGetFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n); r == 0 || r > n {
		return nil
	}
	return buf
}

// ipAdapterAddressDNSEligible is IP_ADAPTER_ADDRESS_DNS_ELIGIBLE.
const ipAdapterAddressDNSEligible = 0x01

// adapters lists addresses and MACs from GetAdaptersAddresses, which, unlike
// Go's net package, says which IPv6 addresses are temporary or deprecated
// (see keepAddr). nil, nil if the call fails.
func adapters() (ips, macs []string) {
	size := uint32(16 << 10)
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || i == 2 {
			return nil, nil
		}
	}
	seenMAC := map[string]bool{}
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || aa.IfType == windows.IF_TYPE_TUNNEL {
			continue
		}
		if aa.PhysicalAddressLength == 6 {
			m := net.HardwareAddr(aa.PhysicalAddress[:6]).String()
			if m != "00:00:00:00:00:00" && !seenMAC[m] {
				seenMAC[m] = true
				macs = append(macs, m)
			}
		}
		if aa.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			a := winAddr{
				IP:          ua.Address.IP(),
				Random:      ua.SuffixOrigin == windows.IpSuffixOriginRandom,
				DNSEligible: ua.Flags&ipAdapterAddressDNSEligible != 0,
				Preferred:   ua.DadState == windows.IpDadStatePreferred,
			}
			if keepAddr(a) {
				ips = append(ips, a.IP.String())
			}
		}
	}
	sort.Strings(macs)
	if ips == nil {
		ips = []string{}
	}
	return ips, macs
}

// fixedDrives lists the local fixed drives (no removable, network or
// optical drives).
func fixedDrives() []api.DiskUse {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var out []api.DiskUse
	for i := 0; i < 26 && len(out) < 32; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_FIXED {
			continue
		}
		var free, tot, totFree uint64
		if windows.GetDiskFreeSpaceEx(p, &free, &tot, &totFree) != nil || tot == 0 {
			continue
		}
		fs := make([]uint16, 32)
		_ = windows.GetVolumeInformation(p, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs)))
		out = append(out, api.DiskUse{Mount: root[:2], FS: windows.UTF16ToString(fs), TotalKB: int64(tot / 1024), AvailKB: int64(free / 1024)})
	}
	return out
}

var (
	svcMu     sync.Mutex
	svcAt     time.Time
	svcKnown  bool
	svcFailed []string
)

// failedServices lists automatic services that stopped with an error. The
// list is read at most every 5 minutes: it opens every service.
func failedServices(uptime int64) (bool, []string) {
	svcMu.Lock()
	defer svcMu.Unlock()
	if time.Since(svcAt) < 5*time.Minute {
		return svcKnown, svcFailed
	}
	svcAt = time.Now()
	svcKnown, svcFailed = false, nil
	m, err := mgr.Connect()
	if err != nil {
		return false, nil
	}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return false, nil
	}
	var failed []string
	for _, n := range names {
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		c, err1 := s.Config()
		st, err2 := s.Query()
		s.Close()
		if err1 != nil || err2 != nil {
			continue
		}
		ws := WinService{AutoStart: c.StartType == mgr.StartAutomatic, Delayed: c.DelayedAutoStart, Stopped: st.State == svc.Stopped, ExitCode: st.Win32ExitCode}
		if !ws.AutoStart || !ws.Stopped || ws.ExitCode == 0 {
			continue
		}
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+n+`\TriggerInfo`, registry.QUERY_VALUE); err == nil {
			k.Close()
			ws.Trigger = true
		}
		if WinServiceFailed(ws, uptime) {
			failed = append(failed, n)
		}
	}
	sort.Strings(failed)
	svcKnown, svcFailed = true, failed
	return svcKnown, svcFailed
}

// SMBIOS returns the raw SMBIOS table, or nil.
func SMBIOS() []byte { return firmwareTable() }

// Memory returns total and available memory in KiB.
func Memory() (total, avail int64) { return memory() }
