package main

import (
	"os"
	"sync"
)

// logFile is the Windows service's log: a service has no console, so the
// agent writes to agent.log next to its config. When the file passes
// maxSize it becomes agent.log.1 (replacing the previous one) and a new
// file starts, so the logs never take more than twice maxSize.
type logFile struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	f       *os.File
	size    int64
}

func openLogFile(path string, maxSize int64) (*logFile, error) {
	l := &logFile{path: path, maxSize: maxSize}
	if err := l.open(); err != nil {
		return nil, err
	}
	if l.size >= maxSize {
		if err := l.rotate(); err != nil && l.f == nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

func (l *logFile) rotate() error {
	l.f.Close()
	_ = os.Remove(l.path + ".1")
	err := os.Rename(l.path, l.path+".1")
	if oerr := l.open(); oerr != nil {
		l.f = nil
		return oerr
	}
	return err // not renamed: logging goes on in the same file
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(p)) > l.maxSize && l.size > 0 {
		if err := l.rotate(); err != nil && l.f == nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}
