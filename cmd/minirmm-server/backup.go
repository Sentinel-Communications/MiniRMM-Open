package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/agecrypt"
	"github.com/sentinel-communications/minirmm-open/internal/server/backup"
	"github.com/sentinel-communications/minirmm-open/internal/server/config"
)

// cmdBackup: backup [-config], backup keygen, backup decrypt.
func cmdBackup(args []string) error {
	sub := ""
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "", "run":
		fs := flag.NewFlagSet("backup", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultPath, "config file")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		e, err := open(*cfgPath, false)
		if err != nil {
			return err
		}
		defer e.close()
		ctx := context.Background()
		res, err := backup.Run(ctx, backup.Options{DB: e.st.DB(), DataDir: e.cfg.DataDir, Dir: e.cfg.BackupDir,
			Recipient: e.cfg.BackupRecipient, Keep: e.cfg.BackupKeep, Now: time.Now()})
		if err != nil {
			_ = e.st.Audit(ctx, "cli", "backup.failed", "", err.Error(), "")
			return err
		}
		_ = e.st.Audit(ctx, "cli", "backup", "", fmt.Sprintf("path=%s size=%d files=%d pruned=%d", res.Path, res.Size, res.Files, len(res.Pruned)), "")
		fmt.Printf("wrote %s (%d bytes, %d files, encrypted to %s)\n", res.Path, res.Size, res.Files, e.cfg.BackupRecipient)
		for _, p := range res.Pruned {
			fmt.Println("removed old backup", p)
		}
		return nil
	case "keygen":
		id, err := agecrypt.GenerateIdentity()
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Keep the secret key (AGE-SECRET-KEY-1…) OFF the server, e.g. in your password manager;")
		fmt.Fprintln(os.Stderr, "put only the public key in server.yaml as backup_recipient.")
		fmt.Printf("# created: %s\n# public key: %s\n%s\n", time.Now().UTC().Format(time.RFC3339), id.Recipient(), id)
		return nil
	case "decrypt":
		fs := flag.NewFlagSet("backup decrypt", flag.ExitOnError)
		idPath := fs.String("identity", "", "age identity file with the AGE-SECRET-KEY-1… line")
		out := fs.String("o", "", "output file (default: standard output)")
		_ = fs.Parse(args)
		if *idPath == "" || fs.NArg() != 1 {
			return errors.New("usage: minirmm-server backup decrypt -identity KEYFILE [-o OUT.tar.gz] BACKUP.tar.gz.age")
		}
		idf, err := os.Open(*idPath)
		if err != nil {
			return err
		}
		defer idf.Close()
		in, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer in.Close()
		var w io.Writer = os.Stdout
		if *out != "" {
			f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			w = f
		}
		return backup.Decrypt(w, in, idf)
	}
	return fmt.Errorf("unknown backup command %q", sub)
}
