//go:build windows

package console

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winPTY is PowerShell on a Windows pseudo console (ConPTY, Windows 10 1809
// and Server 2019 or later).
type winPTY struct {
	console windows.Handle
	process windows.Handle
	in, out *os.File
	mu      sync.Mutex // guards console against use after Close
	closed  bool
	done    chan struct{}
	code    uint32
}

// startShell starts PowerShell as the agent's own account, SYSTEM.
func startShell(_ string, cols, rows int, _ string) (Terminal, error) {
	// Calling a missing function would panic, so look first.
	if windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole").Find() != nil {
		return nil, errors.New("this Windows version has no pseudo consoles: it needs Windows 10 1809, Server 2019 or later")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	exe := filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe")

	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 64<<10); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 64<<10); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, err
	}
	p := &winPTY{done: make(chan struct{}),
		in: os.NewFile(uintptr(inW), "console input"), out: os.NewFile(uintptr(outR), "console output")}
	err = windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, inR, outW, 0, &p.console)
	// The pseudo console has its own copies; ours would keep the pipes open.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	if err != nil {
		p.in.Close()
		p.out.Close()
		return nil, fmt.Errorf("pseudo console: %w", err)
	}
	if err := p.spawn(exe, sys); err != nil {
		go drain(p.out)
		windows.ClosePseudoConsole(p.console)
		p.in.Close()
		return nil, err
	}
	go func() {
		_, _ = windows.WaitForSingleObject(p.process, windows.INFINITE)
		_ = windows.GetExitCodeProcess(p.process, &p.code)
		close(p.done)
	}()
	return p, nil
}

func (p *winPTY) spawn(exe, dir string) error {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	// This attribute's value is the handle itself, not a pointer to it.
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
		*(*unsafe.Pointer)(unsafe.Pointer(&p.console)), unsafe.Sizeof(p.console)); err != nil {
		return err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	// Empty standard handles: otherwise the shell may take over the
	// agent's own instead of the pseudo console's.
	si.Flags = windows.STARTF_USESTDHANDLES
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	cmd, err := windows.UTF16PtrFromString(windows.EscapeArg(exe) + " -NoLogo")
	if err != nil {
		return err
	}
	cwd, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, cmd, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT, nil, cwd, &si.StartupInfo, &pi); err != nil {
		return fmt.Errorf("powershell: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	p.process = pi.Process
	return nil
}

func drain(f *os.File) {
	buf := make([]byte, 4096)
	for {
		if _, err := f.Read(buf); err != nil {
			f.Close()
			return
		}
	}
}

func (p *winPTY) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *winPTY) Write(b []byte) (int, error) { return p.in.Write(b) }

func (p *winPTY) Resize(cols, rows int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	return windows.ResizePseudoConsole(p.console, windows.Coord{X: int16(cols), Y: int16(rows)})
}

func (p *winPTY) Wait() int { <-p.done; return int(p.code) }

// Close ends the pseudo console, which ends the programs on it. Before
// Windows 11 24H2 the call waits until its last output has been read: the
// reader must still be running.
func (p *winPTY) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	gone := make(chan struct{})
	go func() { windows.ClosePseudoConsole(p.console); close(gone) }()
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		_ = windows.TerminateProcess(p.process, 1)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
		}
	}
	select {
	case <-gone:
	case <-time.After(3 * time.Second):
	}
	p.in.Close()
	select {
	case <-p.done:
		windows.CloseHandle(p.process)
	default: // still waited for
	}
}
