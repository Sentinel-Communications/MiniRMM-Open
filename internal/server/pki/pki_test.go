package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testOpts(t *testing.T) Options {
	_, n, err := net.ParseCIDR("192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	return Options{PermittedDNS: []string{"minirmm", "home.arpa"}, PermittedNets: []*net.IPNet{n}}
}

func newCSR(t *testing.T) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestCreateLoadAndServerCert(t *testing.T) {
	dir := t.TempDir()
	ca, created, err := LoadOrCreate(dir, testOpts(t))
	if err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "root.key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("root.key mode %v", fi.Mode().Perm())
	}

	ips := []net.IP{net.ParseIP("192.168.1.10")}
	issued, err := ca.EnsureServerCert([]string{"minirmm", "minirmm.home.arpa"}, ips)
	if err != nil || !issued {
		t.Fatalf("server cert: issued=%v err=%v", issued, err)
	}
	pin1, _ := ca.ServerKeyPin()

	// Second call with the same names does nothing.
	if issued, err := ca.EnsureServerCert([]string{"minirmm"}, ips); err != nil || issued {
		t.Fatalf("expected no reissue: issued=%v err=%v", issued, err)
	}
	// A new IP in the same subnet forces a reissue that keeps the key.
	if issued, err := ca.EnsureServerCert([]string{"minirmm"}, []net.IP{net.ParseIP("192.168.1.11")}); err != nil || !issued {
		t.Fatalf("expected reissue: issued=%v err=%v", issued, err)
	}
	if pin2, _ := ca.ServerKeyPin(); pin2 != pin1 {
		t.Fatalf("server key changed across renewal: %s != %s", pin1, pin2)
	}

	// Reload from disk.
	ca2, created, err := LoadOrCreate(dir, Options{})
	if err != nil || created {
		t.Fatalf("reload: created=%v err=%v", created, err)
	}
	if ca2.RootFingerprint() != ca.RootFingerprint() {
		t.Fatal("fingerprint changed on reload")
	}
	if ca2.ServerCert() == nil {
		t.Fatal("server cert not reloaded")
	}
}

func TestNameConstraintsRefuseOutsideNames(t *testing.T) {
	ca, _, err := LoadOrCreate(t.TempDir(), testOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.EnsureServerCert([]string{"example.com"}, nil); err == nil {
		t.Fatal("expected refusal for a name outside the constraints")
	}
	if _, err := ca.EnsureServerCert(nil, []net.IP{net.ParseIP("192.168.2.5")}); err == nil {
		t.Fatal("expected refusal for an IP outside the constraints")
	}
}

func TestRefuseUnconstrainedRoot(t *testing.T) {
	if _, _, err := LoadOrCreate(t.TempDir(), Options{}); err == nil {
		t.Fatal("expected refusal to create an unconstrained root")
	}
}

func TestAgentCert(t *testing.T) {
	ca, _, err := LoadOrCreate(t.TempDir(), testOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	ic, err := ca.SignAgentCSR(newCSR(t), "agent-123", 0)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(ic.PEM)
	leaf, _ := x509.ParseCertificate(blk.Bytes)
	if leaf.Subject.CommonName != "agent-123" {
		t.Fatalf("CN %q", leaf.Subject.CommonName)
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d < DefaultAgentLifetime || d > DefaultAgentLifetime+time.Hour {
		t.Fatalf("lifetime %v", d)
	}
	inter := x509.NewCertPool()
	inter.AddCert(ca.agentCA)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: ca.ClientCAs(), Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatalf("verify agent cert: %v", err)
	}
	if !ca.IsAgentChain(chains[0]) {
		t.Fatal("IsAgentChain false for an agent certificate")
	}
	// An agent certificate must not work as a server certificate.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.ClientCAs(), Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("agent certificate verified for serverAuth")
	}
	// The server certificate must not pass as an agent.
	if _, err := ca.EnsureServerCert([]string{"minirmm"}, nil); err != nil {
		t.Fatal(err)
	}
	srvInter := x509.NewCertPool()
	srvInter.AddCert(ca.serverCA)
	if _, err := ca.ServerCert().Verify(x509.VerifyOptions{Roots: ca.ClientCAs(), Intermediates: srvInter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("server certificate verified for clientAuth")
	}
}

func TestRejectBadCSR(t *testing.T) {
	ca, _, err := LoadOrCreate(t.TempDir(), testOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.SignAgentCSR([]byte("junk"), "a", 0); err == nil {
		t.Fatal("accepted junk CSR")
	}
}
