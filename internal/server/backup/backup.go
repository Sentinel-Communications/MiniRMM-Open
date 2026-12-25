// Package backup writes encrypted server backups: a consistent copy of the
// database (VACUUM INTO, no sqlite3 CLI needed), the PKI and the secret key,
// as a tar.gz encrypted with age to a recipient whose secret key is kept
// off the server. A stolen backup is useless without that key.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/agecrypt"
)

// Prefix and Suffix name backup files: minirmm-backup-20261212-020000.tar.gz.age.
const (
	Prefix = "minirmm-backup-"
	Suffix = ".tar.gz.age"
)

// Options says what to back up and where.
type Options struct {
	DB        *sql.DB // the open server database
	DataDir   string  // holds pki/ and secret.key
	Dir       string  // where backups go
	Recipient string  // age1…
	Keep      int     // backups kept in Dir
	Now       time.Time
}

// Result describes a written backup.
type Result struct {
	Path   string
	Size   int64
	Files  int
	Pruned []string
}

// Run writes one backup and prunes old ones.
func Run(ctx context.Context, o Options) (*Result, error) {
	if strings.TrimSpace(o.Recipient) == "" {
		return nil, errors.New("no backup recipient: set backup_recipient (an age1… public key) in server.yaml; create the key pair off the server with `minirmm-server backup keygen`")
	}
	rcpt, err := agecrypt.ParseRecipient(o.Recipient)
	if err != nil {
		return nil, fmt.Errorf("backup_recipient: %w", err)
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	// The database copy is plaintext for a moment: it lives in the backup
	// directory (0700, same owner) and is removed whatever happens.
	dbCopy := filepath.Join(o.Dir, fmt.Sprintf("%s%d.db", tempDB, o.Now.UnixNano()))
	defer os.Remove(dbCopy)
	if _, err := o.DB.ExecContext(ctx, `VACUUM INTO ?`, dbCopy); err != nil {
		return nil, fmt.Errorf("copy the database: %w", err)
	}
	name := Prefix + o.Now.UTC().Format("20060102-150405") + Suffix
	final := filepath.Join(o.Dir, name)
	tmp, err := os.OpenFile(final+unfinished, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	pr, pw := io.Pipe()
	encDone := make(chan error, 1)
	go func() {
		err := agecrypt.Encrypt(tmp, pr, rcpt)
		pr.CloseWithError(err)
		encDone <- err
	}()
	files, err := writeTar(pw, dbCopy, o.DataDir)
	pw.CloseWithError(err)
	if encErr := <-encDone; err == nil {
		err = encErr
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		return nil, err
	}
	fi, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	res := &Result{Path: final, Size: fi.Size(), Files: files}
	res.Pruned, err = prune(o.Dir, max(o.Keep, 1))
	return res, err
}

const (
	tempDB     = ".vacuum-"
	unfinished = ".part"
)

// Leftovers are the files that a crash during a backup leaves in dir, as
// patterns: the plaintext copy of the database is one.
func Leftovers(dir string) []string {
	return []string{filepath.Join(dir, tempDB+"*"), filepath.Join(dir, Prefix+"*"+Suffix+unfinished)}
}

// writeTar writes minirmm.db (the copy), secret.key, pki/ and the console
// recordings as tar.gz.
func writeTar(w io.Writer, dbCopy, dataDir string) (int, error) {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	n := 0
	add := func(src, name string) error {
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		mode := int64(fi.Mode().Perm())
		if name == "minirmm.db" {
			mode = 0o600 // VACUUM INTO follows the umask; the DB holds secrets
		}
		hdr := &tar.Header{Name: name, Mode: mode, Size: fi.Size(), ModTime: fi.ModTime(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		// A recording may still be growing: take what the header says.
		if _, err := io.Copy(tw, io.LimitReader(f, fi.Size())); err != nil {
			return err
		}
		n++
		return nil
	}
	if err := add(dbCopy, "minirmm.db"); err != nil {
		return n, err
	}
	if err := add(filepath.Join(dataDir, "secret.key"), "secret.key"); err != nil {
		return n, err
	}
	pki := filepath.Join(dataDir, "pki")
	err := filepath.WalkDir(pki, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dataDir, p)
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel) + "/", Mode: 0o700, Typeflag: tar.TypeDir, ModTime: time.Now()})
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return add(p, filepath.ToSlash(rel))
	})
	if err != nil {
		return n, fmt.Errorf("pki: %w", err)
	}
	recordings, err := filepath.Glob(filepath.Join(dataDir, "recordings", "*.cast"))
	if err != nil {
		return n, err
	}
	for _, p := range recordings {
		// One deleted meanwhile (its retention ended) is no error.
		if err := add(p, "recordings/"+filepath.Base(p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return n, fmt.Errorf("recordings: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return n, err
	}
	return n, gz.Close()
}

// prune removes all but the newest keep backups.
func prune(dir string, keep int) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasPrefix(e.Name(), Prefix) && strings.HasSuffix(e.Name(), Suffix) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // timestamped names sort by age
	var removed []string
	for len(names) > keep {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return removed, err
		}
		removed = append(removed, names[0])
		names = names[1:]
	}
	return removed, nil
}

// Decrypt decrypts a backup with an age identity file's keys.
func Decrypt(dst io.Writer, src io.Reader, identities io.Reader) error {
	ids, err := agecrypt.ParseIdentities(identities)
	if err != nil {
		return err
	}
	return agecrypt.Decrypt(dst, src, ids...)
}

// List returns the tar entries of a decrypted backup (a restore check).
func List(r io.Reader) ([]string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return names, err
		}
		names = append(names, h.Name)
	}
}
