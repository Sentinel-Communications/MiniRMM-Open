// Package pki runs MiniRMM's internal certificate authority.
//
// Layout (all files in one directory, keys 0600):
//
//	root.crt / root.key            ECDSA P-256 root, 10 years, name-constrained
//	server-ca.crt / server-ca.key  intermediate for server certificates (serverAuth only)
//	agent-ca.crt / agent-ca.key    intermediate for agent client certificates (clientAuth only)
//	server.crt / server.key        dashboard and agent-listener certificate, 1 year;
//	                               the key is kept across renewals so pins stay valid
//
// The root carries X.509 name constraints for the server's own names and
// networks, so an admin who imports it into a browser does not trust it for
// any other site.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Lifetimes and margins.
const (
	RootLifetime         = 10 * 365 * 24 * time.Hour
	ServerCertLifetime   = 365 * 24 * time.Hour
	DefaultAgentLifetime = 90 * 24 * time.Hour
	ServerRenewBefore    = 30 * 24 * time.Hour
	Backdate             = 5 * time.Minute // tolerate clock skew on new certificates
)

// Options are used when the CA is first created. Name constraints cannot be
// changed later without a new root, so PermittedNets should cover the whole
// LAN the server may move within, not just its current address.
type Options struct {
	Organization  string
	PermittedDNS  []string     // DNS domains the root may vouch for, e.g. "minirmm", "home.arpa"
	PermittedNets []*net.IPNet // IP ranges the root may vouch for, e.g. 192.168.1.0/24
}

// CA is a loaded certificate authority.
type CA struct {
	dir string

	root, serverCA, agentCA          *x509.Certificate
	rootKey, serverCAKey, agentCAKey *ecdsa.PrivateKey

	mu         sync.RWMutex
	serverCert *tls.Certificate
}

// LoadOrCreate loads the CA from dir, creating the root and both
// intermediates if they do not exist. created reports whether a new CA was made.
func LoadOrCreate(dir string, opts Options) (ca *CA, created bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	ca = &CA{dir: dir}
	if _, err := os.Stat(ca.path("root.crt")); errors.Is(err, os.ErrNotExist) {
		if err := ca.create(opts); err != nil {
			return nil, false, err
		}
		created = true
	}
	if err := ca.load(); err != nil {
		return nil, false, err
	}
	return ca, created, nil
}

func (ca *CA) path(name string) string { return filepath.Join(ca.dir, name) }

func (ca *CA) create(opts Options) error {
	if len(opts.PermittedDNS) == 0 && len(opts.PermittedNets) == 0 {
		return errors.New("pki: refusing to create an unconstrained root: give at least one permitted DNS domain or IP range")
	}
	org := opts.Organization
	if org == "" {
		org = "MiniRMM"
	}
	now := time.Now()

	rootKey, err := newKey()
	if err != nil {
		return err
	}
	root := &x509.Certificate{
		SerialNumber:                randSerial(),
		Subject:                     pkix.Name{Organization: []string{org}, CommonName: org + " Root CA"},
		NotBefore:                   now.Add(-Backdate),
		NotAfter:                    now.Add(RootLifetime),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         opts.PermittedDNS,
		PermittedIPRanges:           opts.PermittedNets,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		return fmt.Errorf("pki: create root: %w", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	mkInter := func(name string, eku x509.ExtKeyUsage) ([]byte, *ecdsa.PrivateKey, error) {
		k, err := newKey()
		if err != nil {
			return nil, nil, err
		}
		t := &x509.Certificate{
			SerialNumber:          randSerial(),
			Subject:               pkix.Name{Organization: []string{org}, CommonName: org + " " + name},
			NotBefore:             now.Add(-Backdate),
			NotAfter:              rootCert.NotAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{eku},
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
		}
		der, err := x509.CreateCertificate(rand.Reader, t, rootCert, &k.PublicKey, rootKey)
		return der, k, err
	}
	srvDER, srvKey, err := mkInter("Server CA", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return fmt.Errorf("pki: create server CA: %w", err)
	}
	agtDER, agtKey, err := mkInter("Agent CA", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return fmt.Errorf("pki: create agent CA: %w", err)
	}

	// Write keys before certificates: root.crt is the marker that the CA exists.
	for _, f := range []struct {
		name string
		key  *ecdsa.PrivateKey
		der  []byte
	}{
		{"agent-ca", agtKey, agtDER},
		{"server-ca", srvKey, srvDER},
		{"root", rootKey, rootDER},
	} {
		if err := writeKey(ca.path(f.name+".key"), f.key); err != nil {
			return err
		}
		if err := writeFile(ca.path(f.name+".crt"), pemCert(f.der), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (ca *CA) load() error {
	var err error
	if ca.root, ca.rootKey, err = loadPair(ca.path("root")); err != nil {
		return err
	}
	if ca.serverCA, ca.serverCAKey, err = loadPair(ca.path("server-ca")); err != nil {
		return err
	}
	if ca.agentCA, ca.agentCAKey, err = loadPair(ca.path("agent-ca")); err != nil {
		return err
	}
	if _, err := os.Stat(ca.path("server.crt")); err == nil {
		c, err := tls.LoadX509KeyPair(ca.path("server.crt"), ca.path("server.key"))
		if err != nil {
			return fmt.Errorf("pki: load server certificate: %w", err)
		}
		ca.serverCert = &c
	}
	return nil
}

// Root returns the root CA certificate.
func (ca *CA) Root() *x509.Certificate { return ca.root }

// RootPEM returns the root CA certificate in PEM form.
func (ca *CA) RootPEM() []byte { return pemCert(ca.root.Raw) }

// AgentCAPEM returns the agent intermediate in PEM form.
func (ca *CA) AgentCAPEM() []byte { return pemCert(ca.agentCA.Raw) }

// RootFingerprint is the SHA-256 of the root certificate's DER, in lowercase
// hex. Agents are installed with it and refuse any server that does not chain
// to a root with this fingerprint.
func (ca *CA) RootFingerprint() string { return Fingerprint(ca.root) }

// Fingerprint returns the SHA-256 of a certificate's DER in lowercase hex.
func Fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// FormatFingerprint renders a hex fingerprint as colon-separated uppercase
// pairs, the form browsers show.
func FormatFingerprint(fp string) string {
	var b bytes.Buffer
	for i := 0; i+1 < len(fp); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(fp[i : i+2])
	}
	return string(bytes.ToUpper(b.Bytes()))
}

// EnsureServerCert issues the server certificate if it is missing, expires
// within ServerRenewBefore, or does not cover the given names. The existing
// key is reused so `curl --pinnedpubkey` pins stay valid. It reports whether
// a new certificate was issued.
func (ca *CA) EnsureServerCert(dnsNames []string, ips []net.IP) (bool, error) {
	ca.mu.RLock()
	cur := ca.serverCert
	ca.mu.RUnlock()
	if cur != nil && cur.Leaf != nil &&
		time.Until(cur.Leaf.NotAfter) > ServerRenewBefore &&
		covers(cur.Leaf, dnsNames, ips) {
		return false, nil
	}

	key, err := loadKey(ca.path("server.key"))
	if errors.Is(err, os.ErrNotExist) {
		if key, err = newKey(); err == nil {
			err = writeKey(ca.path("server.key"), key)
		}
	}
	if err != nil {
		return false, err
	}

	now := time.Now()
	cn := "minirmm"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else if len(ips) > 0 {
		cn = ips[0].String()
	}
	t := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{Organization: ca.root.Subject.Organization, CommonName: cn},
		NotBefore:    now.Add(-Backdate),
		NotAfter:     now.Add(ServerCertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.serverCA, &key.PublicKey, ca.serverCAKey)
	if err != nil {
		return false, fmt.Errorf("pki: issue server certificate: %w", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	if err := ca.verifyServer(leaf); err != nil {
		return false, fmt.Errorf("pki: server certificate for %v %v is outside the root's name constraints (%w); "+
			"add the name or network to ca_permitted_dns / ca_permitted_nets before the CA is created, or create a new CA", dnsNames, ips, err)
	}

	// Chain: leaf, server intermediate, root. The root is included on purpose:
	// a new agent finds it by fingerprint before it has a copy of its own.
	chain := append(append(pemCert(der), pemCert(ca.serverCA.Raw)...), pemCert(ca.root.Raw)...)
	if err := writeFile(ca.path("server.crt"), chain, 0o644); err != nil {
		return false, err
	}
	c := tls.Certificate{
		Certificate: [][]byte{der, ca.serverCA.Raw, ca.root.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	ca.mu.Lock()
	ca.serverCert = &c
	ca.mu.Unlock()
	return true, nil
}

func (ca *CA) verifyServer(leaf *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(ca.root)
	inter := x509.NewCertPool()
	inter.AddCert(ca.serverCA)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func covers(c *x509.Certificate, dnsNames []string, ips []net.IP) bool {
	for _, n := range dnsNames {
		if c.VerifyHostname(n) != nil {
			return false
		}
	}
	for _, ip := range ips {
		if c.VerifyHostname(ip.String()) != nil {
			return false
		}
	}
	return true
}

// GetCertificate is a tls.Config.GetCertificate callback that always returns
// the current server certificate, so renewals take effect without a restart.
func (ca *CA) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	if ca.serverCert == nil {
		return nil, errors.New("pki: no server certificate")
	}
	return ca.serverCert, nil
}

// ServerCert returns the current server leaf certificate, or nil.
func (ca *CA) ServerCert() *x509.Certificate {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	if ca.serverCert == nil {
		return nil
	}
	return ca.serverCert.Leaf
}

// ServerKeyPin returns the server key's public-key pin in the form curl's
// --pinnedpubkey takes: "sha256//<base64 of SHA-256 of the SPKI>".
func (ca *CA) ServerKeyPin() (string, error) {
	leaf := ca.ServerCert()
	if leaf == nil {
		return "", errors.New("pki: no server certificate")
	}
	s := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(s[:]), nil
}

// ClientCAs is the pool the agent listener verifies client certificates
// against: the root only. VerifyAgentChain then checks that the issuing
// intermediate is the agent CA.
func (ca *CA) ClientCAs() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.root)
	return p
}

// IsAgentChain reports whether a verified chain was issued by the agent
// intermediate. Go already enforces that the chain reaches the root and that
// the clientAuth key usage is allowed by every certificate in it.
func (ca *CA) IsAgentChain(chain []*x509.Certificate) bool {
	return len(chain) >= 2 && chain[1].Equal(ca.agentCA)
}

// IssuedAgentCert is a signed agent client certificate.
type IssuedAgentCert struct {
	PEM      []byte
	Serial   string // hex
	NotAfter time.Time
}

// SignAgentCSR issues a client certificate for agentID from a PEM CSR. The
// subject in the CSR is ignored: the certificate's common name is the agent
// ID, and it carries no DNS or IP names, so the root's name constraints do
// not apply to it.
func (ca *CA) SignAgentCSR(csrPEM []byte, agentID string, lifetime time.Duration) (*IssuedAgentCert, error) {
	blk, _ := pem.Decode(csrPEM)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("pki: CSR is not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki: CSR signature: %w", err)
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, errors.New("pki: CSR key must be ECDSA P-256 or P-384")
		}
	default:
		return nil, fmt.Errorf("pki: unsupported CSR key type %T", csr.PublicKey)
	}
	if lifetime <= 0 {
		lifetime = DefaultAgentLifetime
	}
	now := time.Now()
	serial := randSerial()
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: ca.root.Subject.Organization, CommonName: agentID},
		NotBefore:    now.Add(-Backdate),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.agentCA, csr.PublicKey, ca.agentCAKey)
	if err != nil {
		return nil, fmt.Errorf("pki: sign agent certificate: %w", err)
	}
	return &IssuedAgentCert{PEM: pemCert(der), Serial: SerialHex(serial), NotAfter: t.NotAfter}, nil
}

// SerialHex renders a certificate serial number the way MiniRMM stores it.
func SerialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

// --- helpers ---

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeKey(path string, k *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	return writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func loadKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("pki: %s: no PEM data", path)
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

func loadPair(base string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(base + ".crt")
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, nil, fmt.Errorf("pki: %s.crt: no PEM data", base)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := loadKey(base + ".key")
	if err != nil {
		return nil, nil, err
	}
	if !k.PublicKey.Equal(c.PublicKey.(crypto.PublicKey)) {
		return nil, nil, fmt.Errorf("pki: %s.key does not match %s.crt", base, base)
	}
	return c, k, nil
}

// writeFile writes atomically: a temp file in the same directory, fsync, rename.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
