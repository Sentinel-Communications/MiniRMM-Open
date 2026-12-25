//go:build windows

package osutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ConfigPath and StateDir are the defaults for the agent's config file and
// state directory, under %ProgramData%\MiniRMM.
var (
	ConfigPath = filepath.Join(programData(), "MiniRMM", "agent.yaml")
	StateDir   = filepath.Join(programData(), "MiniRMM", "state")
)

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// privateSDDL gives full control to SYSTEM and Administrators only, passed
// on to everything inside, with inheritance from the parent cut off (P):
// ProgramData is readable by every user, so its ACL must not flow in.
const privateSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// SecureDir creates dir if needed and sets the private ACL on it, every
// time: Windows ignores Unix modes, so the ACL is what protects the
// private key, token and tunnel secret. Existing files inside take the new
// inherited entries too.
//
// Any user may create folders in ProgramData, so a folder that is already
// there may have been planted: its owner could always change its ACL back
// and read the key. A folder owned by anyone but SYSTEM, Administrators,
// TrustedInstaller or the admin running this is refused, and the folder
// is then given to Administrators. Inside the MiniRMM folder (the state
// directory), the MiniRMM folder itself is checked first: whoever controls
// it could swap the state directory.
func SecureDir(dir string) error {
	root := filepath.Dir(ConfigPath)
	if rel, err := filepath.Rel(root, dir); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		if err := secureOne(root); err != nil {
			return err
		}
	}
	return secureOne(dir)
}

func secureOne(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkOwner(dir); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	// The DACL above gives Administrators full control, which includes
	// taking ownership; an admin's own account as owner would fail the
	// check when the service (SYSTEM) runs.
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
}

// trustedInstaller is NT SERVICE\TrustedInstaller.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func checkOwner(dir string) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.String() == trustedInstaller {
		return nil
	}
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && owner.Equals(tu.User.Sid) && IsAdmin() {
		return nil
	}
	name := owner.String()
	if acct, dom, _, err := owner.LookupAccount(""); err == nil {
		name = dom + `\` + acct
	}
	return fmt.Errorf("%s already exists and belongs to %s, not to an administrator: it may have been created to read the agent's keys. Check it, delete it, and run this again", dir, name)
}

// ConfigDir creates the config file's directory. The default one,
// %ProgramData%\MiniRMM, gets the private ACL: agent.yaml (which may hold
// the tunnel secret) and the log sit in it. Another directory given with
// --config is only created, never re-permissioned: it may be a folder
// that other things use.
func ConfigDir(dir string) error {
	if strings.EqualFold(filepath.Clean(dir), filepath.Dir(ConfigPath)) {
		return SecureDir(dir)
	}
	return os.MkdirAll(dir, 0o700)
}

// IsAdmin reports whether the process runs elevated (or as SYSTEM).
func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Emulated reports whether this is a 32-bit program on a 64-bit Windows.
// Windows then shows it other files and registry keys in many places.
func Emulated() bool {
	var wow bool
	return windows.IsWow64Process(windows.CurrentProcess(), &wow) == nil && wow
}

var getTickCount64 = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

// SinceBoot is how long Windows has been running, sleep included. On 32-bit
// Windows, windows.DurationSinceBoot drops the upper half of the answer:
// after 49.7 days it starts again at zero.
func SinceBoot() time.Duration {
	low, high, _ := getTickCount64.Call()
	ms := uint64(low)
	if unsafe.Sizeof(low) == 4 {
		ms |= uint64(high) << 32
	}
	return time.Duration(ms) * time.Millisecond
}
