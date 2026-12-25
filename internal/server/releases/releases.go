// Package releases takes signed agent releases into the server: it checks
// the signature against the configured release key, keeps the binary in
// the releases directory under its SHA-256 and records it.
package releases

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Dir is where binaries are kept, under the server's data directory.
func Dir(dataDir string) string { return filepath.Join(dataDir, "releases") }

// Path is a release binary's file.
func Path(dataDir, sha string) string { return filepath.Join(Dir(dataDir), sha) }

// packMu: one binary is compressed at a time, and only once.
var packMu sync.Mutex

// Compressed opens a release binary's gzip copy, made at the first call,
// and returns its size.
func Compressed(dataDir, sha string) (*os.File, int64, error) {
	path := Path(dataDir, sha) + ".gz"
	open := func() (*os.File, int64, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, 0, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, 0, err
		}
		return f, fi.Size(), nil
	}
	if f, n, err := open(); err == nil {
		return f, n, nil
	}
	packMu.Lock()
	defer packMu.Unlock()
	if f, n, err := open(); err == nil {
		return f, n, nil // someone else just made it
	}
	src, err := os.Open(Path(dataDir, sha))
	if err != nil {
		return nil, 0, err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(Dir(dataDir), tempPrefix)
	if err != nil {
		return nil, 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	z := gzip.NewWriter(tmp)
	if _, err := io.Copy(z, src); err != nil {
		return nil, 0, err
	}
	if err := errors.Join(z.Close(), tmp.Sync(), tmp.Close(), os.Chmod(tmp.Name(), 0o640)); err != nil {
		return nil, 0, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, 0, err
	}
	return open()
}

const tempPrefix = ".upload-"

// Remove deletes a release's files.
func Remove(dataDir, sha string) error {
	var errs []error
	for _, p := range []string{Path(dataDir, sha), Path(dataDir, sha) + ".gz"} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Leftovers are the files that a crash leaves half-written, as a pattern.
func Leftovers(dataDir string) string { return filepath.Join(Dir(dataDir), tempPrefix+"*") }

// Known reports whether a release is imported already, once its signature
// is found good: its binary needn't be downloaded again.
func Known(ctx context.Context, st *store.Store, pubKey string, manifest, sig []byte) (bool, error) {
	_, old, err := check(ctx, st, pubKey, manifest, sig)
	return old != nil, err
}

// check verifies a release's signature, and returns its manifest and the
// release if it is imported already.
func check(ctx context.Context, st *store.Store, pubKey string, manifest, sig []byte) (*release.Manifest, *store.Release, error) {
	if pubKey == "" {
		return nil, nil, errors.New("no release key: set release_pubkey in server.yaml, or use a server built with one")
	}
	keys, err := release.ParsePublicKeys(pubKey)
	if err != nil {
		return nil, nil, err
	}
	m, err := release.VerifyAny(keys, manifest, sig)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(release.Platforms, m.Platform) {
		return nil, nil, fmt.Errorf("platform %q is not one MiniRMM builds agents for", m.Platform)
	}
	if m.Protocol > api.ProtocolVersion {
		return nil, nil, fmt.Errorf("this agent speaks protocol %d and this server only %d: upgrade the server first", m.Protocol, api.ProtocolVersion)
	}
	old, err := st.GetRelease(ctx, m.Version, m.Platform)
	if errors.Is(err, store.ErrNotFound) {
		return m, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	if old.SHA256 != m.SHA256 {
		return nil, nil, fmt.Errorf("%s %s is already imported with a different binary; releases cannot be replaced, sign a new version", m.Version, m.Platform)
	}
	return m, old, nil
}

// Intake verifies and stores one release binary. pubKey holds the trusted
// keys, comma-separated: a signature by any of them is accepted.
func Intake(ctx context.Context, st *store.Store, dataDir, pubKey string, bin io.Reader, manifest, sig []byte, by string) (*store.Release, error) {
	m, old, err := check(ctx, st, pubKey, manifest, sig)
	if err != nil {
		return nil, err
	}
	if old != nil {
		return old, store.ErrExists
	}
	dir := Dir(dataDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, tempPrefix)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, io.LimitReader(bin, m.Size+1)); err != nil {
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := m.CheckBinary(tmp); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), Path(dataDir, m.SHA256)); err != nil {
		return nil, err
	}
	r := &store.Release{Version: m.Version, Platform: m.Platform, Protocol: m.Protocol, SHA256: m.SHA256, Size: m.Size,
		Manifest: manifest, Signature: string(sig), CreatedBy: by}
	if err := st.AddRelease(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

// ImportDir imports every signed agent in a build directory
// (minirmm-agent-*, with .manifest.json and .sig next to it, as `make dist`
// writes them).
func ImportDir(ctx context.Context, st *store.Store, dataDir, pubKey, dir, by string) (added []*store.Release, skipped []string, err error) {
	names, err := filepath.Glob(filepath.Join(dir, "minirmm-agent-*.manifest.json"))
	if err != nil {
		return nil, nil, err
	}
	if len(names) == 0 {
		return nil, nil, fmt.Errorf("no signed agents in %s (minirmm-agent-*.manifest.json); build with make dist RELEASE_KEY=...", dir)
	}
	for _, mp := range names {
		bp := mp[:len(mp)-len(".manifest.json")]
		man, err := os.ReadFile(mp)
		if err != nil {
			return added, skipped, err
		}
		sig, err := os.ReadFile(bp + ".sig")
		if err != nil {
			return added, skipped, err
		}
		f, err := os.Open(bp)
		if err != nil {
			return added, skipped, err
		}
		r, err := Intake(ctx, st, dataDir, pubKey, f, man, sig, by)
		f.Close()
		if errors.Is(err, store.ErrExists) {
			skipped = append(skipped, fmt.Sprintf("%s %s (already imported)", r.Version, r.Platform))
			continue
		}
		if err != nil {
			return added, skipped, fmt.Errorf("%s: %w", filepath.Base(bp), err)
		}
		added = append(added, r)
	}
	return added, skipped, nil
}
