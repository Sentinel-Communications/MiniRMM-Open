package client

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// serverFiles are the state files that belong to one server: they mean
// nothing to a server with another CA.
var serverFiles = []string{"identity.json", "ca.crt", "transport.json"}

// EnrolledCA returns the fingerprint of the CA copy in stateDir, or "" when
// the agent has none (never enrolled).
func EnrolledCA(stateDir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, "ca.crt"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("%s: no PEM data", filepath.Join(stateDir, "ca.crt"))
	}
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", err
	}
	return fingerprint(root), nil
}

// SetAsideServer moves the previous server's identity, CA copy and
// transport state to *.replaced, so the agent can enroll with a server that
// has another CA (a reinstalled or different server). Nothing is deleted:
// the files stay until the next replacement.
func SetAsideServer(stateDir string) error {
	for _, name := range serverFiles {
		p := filepath.Join(stateDir, name)
		if err := os.Rename(p, p+".replaced"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// PrepareEnroll readies stateDir for enrolling with the server whose CA is
// caFP. When the agent is enrolled with a server that has another CA (it
// was reinstalled, or this is a move), the old identity and CA copy are
// useless there and would stop the client from loading: with force they
// are set aside and the old CA's fingerprint is returned; without, it is an
// error. install.sh passes --force on a host that is already enrolled.
func PrepareEnroll(stateDir, caFP string, force bool) (string, error) {
	oldCA, err := EnrolledCA(stateDir)
	if err != nil || oldCA == "" || oldCA == caFP {
		return "", err
	}
	if !force {
		return "", fmt.Errorf("this agent is enrolled with another server (CA %s…); use --force to enroll with the server whose CA is %s…", short(oldCA), short(caFP))
	}
	if err := SetAsideServer(stateDir); err != nil {
		return "", fmt.Errorf("setting aside the previous server's identity: %w", err)
	}
	return oldCA, nil
}

func short(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}
