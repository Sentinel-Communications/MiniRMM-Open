// minirmm-release creates the release signing key and signs agent builds.
// Run it on a build machine, never on the MiniRMM server: the server only
// holds the public key.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "sign-sums":
		err = signSums(os.Args[2:])
	case "verify-sums":
		err = verifySums(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: minirmm-release <command>

  keygen -key FILE -pub FILE
         create an ed25519 release key. Keep FILE (the private key) off the
         MiniRMM server; the public key goes into the build (deploy/release.pub).
  sign   -key FILE -version X.Y.Z -platform linux/amd64 BINARY
         write BINARY.manifest.json and BINARY.sig
  verify -pub FILE BINARY
         check BINARY against BINARY.manifest.json and BINARY.sig
  sign-sums -key FILE SHA256SUMS
         write SHA256SUMS.sig, which the server installers check
  verify-sums -pub FILE SHA256SUMS
         check SHA256SUMS against SHA256SUMS.sig
`)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file to create")
	pubPath := fs.String("pub", "", "public key file to write")
	_ = fs.Parse(args)
	if *keyPath == "" || *pubPath == "" {
		return errors.New("-key and -pub are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w (refusing to overwrite a key)", err)
	}
	if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed())); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(*pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("private key: %s (keep it off the server, back it up)\npublic key:  %s\n", *keyPath, *pubPath)
	return nil
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	version := fs.String("version", "", "release version (semver)")
	platform := fs.String("platform", "", "GOOS/GOARCH of the binary")
	protocol := fs.Int("protocol", api.ProtocolVersion, "agent protocol version of the binary")
	_ = fs.Parse(args)
	if *keyPath == "" || *version == "" || *platform == "" || fs.NArg() != 1 {
		return errors.New("usage: sign -key FILE -version X.Y.Z -platform linux/amd64 BINARY")
	}
	kb, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	key, err := release.ParsePrivateKey(string(kb))
	if err != nil {
		return err
	}
	bin := fs.Arg(0)
	b, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	man, err := release.Build(bytes.NewReader(b), *version, *platform, *protocol)
	if err != nil {
		return err
	}
	if err := os.WriteFile(bin+".manifest.json", man, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(bin+".sig", release.Sign(key, man), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s: %s %s\n", bin, *version, *platform)
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubPath := fs.String("pub", "", "public key file (one or more keys, one per line or comma-separated)")
	_ = fs.Parse(args)
	if *pubPath == "" || fs.NArg() != 1 {
		return errors.New("usage: verify -pub FILE BINARY")
	}
	pb, err := os.ReadFile(*pubPath)
	if err != nil {
		return err
	}
	keys, err := release.ParsePublicKeys(string(pb))
	if err != nil {
		return err
	}
	bin := fs.Arg(0)
	man, err := os.ReadFile(bin + ".manifest.json")
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(bin + ".sig")
	if err != nil {
		return err
	}
	m, err := release.VerifyAny(keys, man, sig)
	if err != nil {
		return err
	}
	f, err := os.Open(bin)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := m.CheckBinary(f); err != nil {
		return err
	}
	fmt.Printf("ok: %s %s, protocol %d\n", m.Version, m.Platform, m.Protocol)
	return nil
}

func signSums(args []string) error {
	fs := flag.NewFlagSet("sign-sums", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	_ = fs.Parse(args)
	if *keyPath == "" || fs.NArg() != 1 {
		return errors.New("usage: sign-sums -key FILE SHA256SUMS")
	}
	kb, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	key, err := release.ParsePrivateKey(string(kb))
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if err := os.WriteFile(fs.Arg(0)+".sig", release.SignSums(key, sums), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s\n", fs.Arg(0))
	return nil
}

func verifySums(args []string) error {
	fs := flag.NewFlagSet("verify-sums", flag.ExitOnError)
	pubPath := fs.String("pub", "", "public key file (one or more keys, one per line or comma-separated)")
	_ = fs.Parse(args)
	if *pubPath == "" || fs.NArg() != 1 {
		return errors.New("usage: verify-sums -pub FILE SHA256SUMS")
	}
	pb, err := os.ReadFile(*pubPath)
	if err != nil {
		return err
	}
	keys, err := release.ParsePublicKeys(string(pb))
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(fs.Arg(0) + ".sig")
	if err != nil {
		return err
	}
	if err := release.VerifySums(keys, sums, sig); err != nil {
		return err
	}
	fmt.Printf("ok: %s\n", fs.Arg(0))
	return nil
}
