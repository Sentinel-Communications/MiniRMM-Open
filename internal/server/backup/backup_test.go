package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/agecrypt"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func TestBackupRoundTrip(t *testing.T) {
	ctx := store.AsServer(context.Background())
	data := t.TempDir()
	st, err := store.Open(filepath.Join(data, "minirmm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetSetting(ctx, "marker", "backed-up"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(data, "secret.key"), bytes.Repeat([]byte{7}, 32), 0o600)
	_ = os.MkdirAll(filepath.Join(data, "pki", "agents"), 0o700)
	_ = os.WriteFile(filepath.Join(data, "pki", "root.key"), []byte("ROOT KEY"), 0o600)
	_ = os.WriteFile(filepath.Join(data, "pki", "agents", "int.crt"), []byte("INT"), 0o644)

	_ = os.MkdirAll(filepath.Join(data, "recordings"), 0o700)
	_ = os.WriteFile(filepath.Join(data, "recordings", "s1.cast"), []byte("RECORDING"), 0o600)

	id, _ := agecrypt.GenerateIdentity()
	dir := filepath.Join(data, "backups")
	o := Options{DB: st.DB(), DataDir: data, Dir: dir, Recipient: id.Recipient().String(), Keep: 2}
	if _, err := Run(ctx, Options{DB: st.DB(), DataDir: data, Dir: dir, Keep: 2}); err == nil || !strings.Contains(err.Error(), "backup_recipient") {
		t.Fatalf("no recipient: %v", err)
	}
	var last *Result
	for i := range 3 {
		o.Now = time.Date(2026, 12, 12, 2, 0, i, 0, time.UTC)
		if last, err = Run(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if len(last.Pruned) != 1 || last.Pruned[0] != "minirmm-backup-20261212-020000.tar.gz.age" {
		t.Fatalf("pruned %v", last.Pruned)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("%d files left in the backup dir (temp files must be gone)", len(entries))
	}
	if fi, _ := os.Stat(last.Path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	enc, _ := os.ReadFile(last.Path)
	if bytes.Contains(enc, []byte("ROOT KEY")) || bytes.Contains(enc, []byte("backed-up")) {
		t.Fatal("plaintext in the backup")
	}

	// Decrypt and restore into a fresh directory.
	var tgz bytes.Buffer
	if err := Decrypt(&tgz, bytes.NewReader(enc), strings.NewReader(id.String()+"\n")); err != nil {
		t.Fatal(err)
	}
	names, err := List(bytes.NewReader(tgz.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"minirmm.db", "secret.key", "pki/", "pki/root.key", "pki/agents/int.crt", "recordings/s1.cast"} {
		if !slices.Contains(names, want) {
			t.Fatalf("%s missing from %v", want, names)
		}
	}
	restore := t.TempDir()
	gz, _ := gzip.NewReader(&tgz)
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if h.Typeflag == tar.TypeDir {
			_ = os.MkdirAll(filepath.Join(restore, h.Name), 0o700)
			continue
		}
		b, _ := io.ReadAll(tr)
		_ = os.MkdirAll(filepath.Dir(filepath.Join(restore, h.Name)), 0o700)
		_ = os.WriteFile(filepath.Join(restore, h.Name), b, os.FileMode(h.Mode))
	}
	st2, err := store.Open(filepath.Join(restore, "minirmm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if v, err := st2.GetSetting(ctx, "marker"); err != nil || v != "backed-up" {
		t.Fatalf("restored DB: %q %v", v, err)
	}
	if fi, _ := os.Stat(filepath.Join(restore, "minirmm.db")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("restored DB mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Join(restore, "pki", "root.key")); fi.Mode().Perm() != 0o600 {
		t.Fatal("key mode not kept")
	}
	// The wrong key cannot read it.
	other, _ := agecrypt.GenerateIdentity()
	if err := Decrypt(io.Discard, bytes.NewReader(enc), strings.NewReader(other.String())); err == nil {
		t.Fatal("decrypted with another key")
	}
}
