//go:build windows

package inventory

import (
	"context"
	"runtime"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func str(k registry.Key, name string) string {
	v, _, _ := k.GetStringValue(name)
	return strings.TrimSpace(v)
}

func hardware() api.Hardware {
	h := api.Hardware{Cores: runtime.NumCPU()}
	h.MemoryKB, _ = facts.Memory()
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE); err == nil {
		h.Vendor, h.Model = str(k, "SystemManufacturer"), str(k, "SystemProductName")
		h.BIOS = strings.TrimSpace(str(k, "BIOSVendor") + " " + str(k, "BIOSVersion") + " " + str(k, "BIOSReleaseDate"))
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		h.CPU = str(k, "ProcessorNameString")
		k.Close()
	}
	h.Serial = facts.ParseSMBIOSSerial(facts.SMBIOS())
	return h
}

// software reads the programs Windows lists under "Installed apps": the
// Uninstall keys, 64- and 32-bit, without system components and updates.
func software(context.Context) (string, []api.Software, error) {
	var out []api.Software
	seen := map[string]bool{}
	var lastErr error
	for _, path := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			lastErr = err
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name := str(sk, "DisplayName")
			sys, _, _ := sk.GetIntegerValue("SystemComponent")
			parent := str(sk, "ParentKeyName")
			sw := api.Software{Name: name, Version: str(sk, "DisplayVersion"), Publisher: str(sk, "Publisher")}
			sk.Close()
			if name == "" || sys == 1 || parent != "" || seen[name+"\x00"+sw.Version] {
				continue
			}
			seen[name+"\x00"+sw.Version] = true
			out = append(out, sw)
		}
	}
	if out == nil && lastErr != nil {
		return "windows", nil, lastErr
	}
	return "windows", out, nil
}
