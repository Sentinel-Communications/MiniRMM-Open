// Package releases takes signed agent releases into the server: it checks
// the signature against the configured release key, keeps the binary in
// the releases directory under its SHA-256 and records it.
package releases

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Dir is where binaries are kept, under the server's data directory.
func Dir(dataDir string) string { return filepath.Join(dataDir, "releases") }

// Path is a release binary's file.
func Path(dataDir, sha string) string { return filepath.Join(Dir(dataDir), sha) }

// Intake verifies and stores one release binary. pubKey holds the trusted
// keys, comma-separated: a signature by any of them is accepted.
func Intake(ctx context.Context, st *store.Store, dataDir, pubKey string, bin io.Reader, manifest, sig []byte, by string) (*store.Release, error) {
	if pubKey == "" {
		return nil, errors.New("no release key: set release_pubkey in server.yaml, or use a server built with one")
	}
	keys, err := release.ParsePublicKeys(pubKey)
	if err != nil {
		return nil, err
	}
	m, err := release.VerifyAny(keys, manifest, sig)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(release.Platforms, m.Platform) {
		return nil, fmt.Errorf("platform %q is not one MiniRMM builds agents for", m.Platform)
	}
	if m.Protocol > api.ProtocolVersion {
		return nil, fmt.Errorf("this agent speaks protocol %d and this server only %d: upgrade the server first", m.Protocol, api.ProtocolVersion)
	}
	if old, err := st.GetRelease(ctx, m.Version, m.Platform); err == nil {
		if old.SHA256 == m.SHA256 {
			return old, store.ErrExists
		}
		return nil, fmt.Errorf("%s %s is already imported with a different binary; releases cannot be replaced, sign a new version", m.Version, m.Platform)
	}
	dir := Dir(dataDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".upload-")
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
