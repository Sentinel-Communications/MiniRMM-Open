// Package client is the agent's connection to the server: CA pinning,
// enrollment, mutual TLS, certificate renewal and the JSON calls.
//
// Server trust: the agent is installed with the SHA-256 fingerprint of the
// server's root CA. On every connection the server's chain must verify up to
// a root with exactly that fingerprint and name the configured server host.
// Before enrollment the agent has no copy of the root, so it takes it from
// the chain the server presents (the server sends its root on purpose) but
// only if its fingerprint matches. There is no trust-on-first-use.
package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Protocol is the protocol version this agent sends (tests change it).
var Protocol = api.ProtocolVersion

// Identity is everything the agent needs to authenticate, stored in one
// file (identity.json, 0600) so it is replaced atomically.
type Identity struct {
	AgentID  string `json:"agent_id"`
	Token    string `json:"token"`
	CertPEM  string `json:"cert"`
	ChainPEM string `json:"chain"`
	KeyPEM   string `json:"key"`

	tlsCert *tls.Certificate
}

// Leaf returns the parsed client certificate.
func (id *Identity) Leaf() *x509.Certificate { return id.tlsCert.Leaf }

// ErrNotEnrolled is returned when there is no identity on disk.
var ErrNotEnrolled = errors.New("agent is not enrolled; run `minirmm-agent enroll`")

// APIError is a non-2xx response from the server.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("server: %d %s (%s)", e.Status, e.Message, e.Code)
	}
	return fmt.Sprintf("server: %d %s", e.Status, e.Message)
}

// IsCode reports whether err is an APIError with the given code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

// IsStatus reports whether err is an APIError with the given HTTP status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// Client talks to the server.
type Client struct {
	cfg  *config.Config
	log  *slog.Logger
	host string

	mu   sync.RWMutex
	id   *Identity
	root *x509.Certificate

	http *http.Client
	tr   *http.Transport

	// Tunnel path (see transport.go).
	tun   *http.Client
	tunTr *http.Transport
	tmu   sync.Mutex
	ts    transportState
	route routeState
	nowFn func() time.Time
}

// New creates a client and loads the identity and CA copy if present.
func New(cfg *config.Config, log *slog.Logger) (*Client, error) {
	var host string
	if cfg.Server != "" {
		h, _, err := net.SplitHostPort(cfg.Server)
		if err != nil {
			return nil, err
		}
		host = h
	}
	c := &Client{cfg: cfg, log: log, host: host, nowFn: time.Now}
	// The state dir holds the private key and token: made private (0700,
	// or an admin-only ACL on Windows) every time.
	if err := osutil.SecureDir(cfg.StateDir); err != nil {
		return nil, err
	}
	if err := c.loadRoot(); err != nil {
		return nil, err
	}
	if err := c.loadIdentity(); err != nil && !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	c.tr = &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Default verification is replaced, not skipped: VerifyConnection
			// below checks the chain against the pinned root and the host name.
			InsecureSkipVerify:   true,
			VerifyConnection:     c.verifyServer,
			GetClientCertificate: c.clientCert,
		},
		Proxy:               nil, // never send agent traffic through an environment proxy
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConns:        2,
	}
	c.http = &http.Client{Transport: c.tr, Timeout: 60 * time.Second, CheckRedirect: noRedirects}
	c.initTunnel()
	if err := c.loadTransportState(); err != nil {
		log.Warn("ignoring unreadable transport state", "err", err)
	}
	return c, nil
}

func (c *Client) identityPath() string { return filepath.Join(c.cfg.StateDir, "identity.json") }
func (c *Client) rootPath() string     { return filepath.Join(c.cfg.StateDir, "ca.crt") }

// Identity returns the current identity, or nil if not enrolled.
func (c *Client) Identity() *Identity {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.id
}

func (c *Client) loadRoot() error {
	b, err := os.ReadFile(c.rootPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return fmt.Errorf("%s: no PEM data", c.rootPath())
	}
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	if fp := fingerprint(root); fp != c.cfg.CAFingerprint {
		return fmt.Errorf("%s has fingerprint %s but the config pins %s; refusing to run", c.rootPath(), fp, c.cfg.CAFingerprint)
	}
	c.root = root
	return nil
}

func (c *Client) loadIdentity() error {
	b, err := os.ReadFile(c.identityPath())
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotEnrolled
	}
	if err != nil {
		return err
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return fmt.Errorf("%s: %w", c.identityPath(), err)
	}
	if err := id.parse(); err != nil {
		return fmt.Errorf("%s: %w", c.identityPath(), err)
	}
	c.id = &id
	return nil
}

func (id *Identity) parse() error {
	cert, err := tls.X509KeyPair([]byte(id.CertPEM+id.ChainPEM), []byte(id.KeyPEM))
	if err != nil {
		return err
	}
	id.tlsCert = &cert
	return nil
}

func (c *Client) saveIdentity(id *Identity) error {
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(c.identityPath(), b, 0o600)
}

// verifyServer checks the server's chain against the pinned root.
func (c *Client) verifyServer(cs tls.ConnectionState) error {
	certs := cs.PeerCertificates
	if len(certs) == 0 {
		return errors.New("server presented no certificate")
	}
	c.mu.RLock()
	root := c.root
	c.mu.RUnlock()
	if root == nil {
		for _, cert := range certs[1:] {
			if fingerprint(cert) == c.cfg.CAFingerprint {
				root = cert
				break
			}
		}
		if root == nil {
			return fmt.Errorf("server's certificate chain does not include the pinned CA %s: wrong server, or someone in between", c.cfg.CAFingerprint)
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	for _, cert := range certs[1:] {
		inter.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       c.host,
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("server certificate does not verify against the pinned CA: %w", err)
	}
	return nil
}

func (c *Client) clientCert(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.id == nil {
		return &tls.Certificate{}, nil // no certificate yet (enrollment)
	}
	return c.id.tlsCert, nil
}

// do sends a JSON request over the path the transport mode picks (see
// transport.go) and decodes a JSON response into out (if not nil).
func (c *Client) do(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.route.do(ctx, c, path, body, out)
}

// endpoint returns the base URL, HTTP client and authentication headers of
// one path: lan or tunnel.
func (c *Client) endpoint(via string) (base string, hc *http.Client, h http.Header, err error) {
	h = http.Header{}
	h.Set(api.HeaderProtocol, strconv.Itoa(Protocol))
	if id := c.Identity(); id != nil {
		h.Set(api.HeaderAgentID, id.AgentID)
		h.Set("Authorization", "Bearer "+id.Token)
	}
	switch via {
	case api.TransportLAN:
		if c.cfg.Server == "" {
			return "", nil, nil, errNoLAN
		}
		return "https://" + c.cfg.Server, c.http, h, nil
	case api.TransportTunnel:
		tset := c.tunnelSettings()
		if tset == nil {
			return "", nil, nil, errNoTunnel
		}
		// Cloudflare Access service token: Access checks these at the edge
		// and replaces them with a signed token the server verifies.
		h.Set("CF-Access-Client-Id", tset.ClientID)
		h.Set("CF-Access-Client-Secret", tset.ClientSecret)
		return tset.URL, c.tun, h, nil
	}
	return "", nil, nil, fmt.Errorf("unknown path %q", via)
}

// send makes one request over one path: lan or tunnel.
func (c *Client) send(ctx context.Context, via, path string, body []byte, out any) error {
	base, hc, hdr, err := c.endpoint(via)
	if err != nil {
		return err
	}
	dl, big := out.(*download)
	if big {
		// The 60-second limit is for a whole answer: too little for a
		// binary over a slow line. Here only silence ends it.
		slow := *hc
		slow.Timeout = 0
		hc = &slow
		var cancel context.CancelCauseFunc
		ctx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		dl.quiet = time.AfterFunc(downloadQuiet, func() { cancel(errQuiet) })
		defer dl.quiet.Stop()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = hdr
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return quietErr(ctx, err)
	}
	defer resp.Body.Close()
	if big && resp.StatusCode/100 == 2 {
		return quietErr(ctx, dl.receive(resp))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e api.Error
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = http.StatusText(resp.StatusCode)
		}
		return &APIError{Status: resp.StatusCode, Code: e.Code, Message: e.Error}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Enroll obtains an identity with a one-time token. If the agent already has
// an identity, it asks to keep its agent ID (re-enrollment keeps history).
func (c *Client) Enroll(ctx context.Context, token string, facts api.Facts) (*api.EnrollResponse, error) {
	key, csrPEM, err := newKeyAndCSR()
	if err != nil {
		return nil, err
	}
	req := api.EnrollRequest{Token: token, CSR: string(csrPEM), Facts: facts}
	if old := c.Identity(); old != nil {
		req.AgentID, req.AgentToken = old.AgentID, old.Token
	}
	// Enrollment must not present the old certificate or token.
	c.mu.Lock()
	prev := c.id
	c.id = nil
	c.mu.Unlock()
	c.tr.CloseIdleConnections()

	var resp api.EnrollResponse
	if err := c.do(ctx, "/api/agent/enroll", req, &resp); err != nil {
		c.mu.Lock()
		c.id = prev
		c.mu.Unlock()
		return nil, err
	}

	// Keep a copy of the root, checked against the pin.
	blk, _ := pem.Decode([]byte(resp.RootCA))
	if blk == nil {
		return nil, errors.New("enroll: server sent no root CA")
	}
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if fingerprint(root) != c.cfg.CAFingerprint {
		return nil, errors.New("enroll: server sent a root CA that does not match the pinned fingerprint")
	}
	id := &Identity{AgentID: resp.AgentID, Token: resp.AgentToken, CertPEM: resp.Cert, ChainPEM: resp.Chain, KeyPEM: string(encodeKey(key))}
	if err := id.parse(); err != nil {
		return nil, fmt.Errorf("enroll: server sent an unusable certificate: %w", err)
	}
	if err := c.checkAgentCert(id, root); err != nil {
		return nil, err
	}
	if err := writeAtomic(c.rootPath(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o644); err != nil {
		return nil, err
	}
	if err := c.saveIdentity(id); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.root, c.id = root, id
	c.mu.Unlock()
	c.tr.CloseIdleConnections()
	return &resp, nil
}

// checkAgentCert makes sure an issued certificate is for our key, our agent
// ID and chains to the root as a client certificate.
func (c *Client) checkAgentCert(id *Identity, root *x509.Certificate) error {
	leaf := id.tlsCert.Leaf
	if leaf.Subject.CommonName != id.AgentID {
		return fmt.Errorf("certificate is for %q, not %q", leaf.Subject.CommonName, id.AgentID)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	for _, der := range id.tlsCert.Certificate[1:] {
		if ic, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(ic)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("issued certificate does not verify: %w", err)
	}
	return nil
}

// NeedsRenewal reports whether two thirds of the certificate's lifetime have passed.
func (c *Client) NeedsRenewal() bool {
	id := c.Identity()
	if id == nil {
		return false
	}
	l := id.Leaf()
	life := l.NotAfter.Sub(l.NotBefore)
	return time.Now().After(l.NotBefore.Add(life * 2 / 3))
}

// Renew gets a new certificate for a new key over the current mTLS session
// and switches to it. The old identity file is replaced in one rename.
func (c *Client) Renew(ctx context.Context) error {
	old := c.Identity()
	if old == nil {
		return ErrNotEnrolled
	}
	key, csrPEM, err := newKeyAndCSR()
	if err != nil {
		return err
	}
	var resp api.RenewResponse
	if err := c.do(ctx, "/api/agent/renew", api.RenewRequest{CSR: string(csrPEM)}, &resp); err != nil {
		return err
	}
	id := &Identity{AgentID: old.AgentID, Token: old.Token, CertPEM: resp.Cert, ChainPEM: resp.Chain, KeyPEM: string(encodeKey(key))}
	if err := id.parse(); err != nil {
		return fmt.Errorf("renew: server sent an unusable certificate: %w", err)
	}
	c.mu.RLock()
	root := c.root
	c.mu.RUnlock()
	if err := c.checkAgentCert(id, root); err != nil {
		return fmt.Errorf("renew: %w", err)
	}
	if err := c.saveIdentity(id); err != nil {
		return err
	}
	c.mu.Lock()
	c.id = id
	c.mu.Unlock()
	c.tr.CloseIdleConnections() // next handshake presents the new certificate
	return nil
}

// Checkin sends facts and returns jobs.
func (c *Client) Checkin(ctx context.Context, f api.Facts) (*api.CheckinResponse, error) {
	return c.CheckinPVE(ctx, f, nil)
}

// CheckinPVE checks in with Proxmox node facts (nil: none this time).
func (c *Client) CheckinPVE(ctx context.Context, f api.Facts, pve *api.PVEFacts) (*api.CheckinResponse, error) {
	if c.Identity() == nil {
		return nil, ErrNotEnrolled
	}
	var resp api.CheckinResponse
	req := api.CheckinRequest{Facts: f, TunnelVersion: c.pushedTunnelVersion(), Transport: c.Mode(), PVE: pve}
	if err := c.do(ctx, "/api/agent/checkin", req, &resp); err != nil {
		return nil, err
	}
	c.applyCheckin(&resp)
	return &resp, nil
}

// SendResult posts a job result.
func (c *Client) SendResult(ctx context.Context, r api.JobResult) error {
	if c.Identity() == nil {
		return ErrNotEnrolled
	}
	return c.do(ctx, "/api/agent/jobs/"+r.JobID+"/result", r, nil)
}

// SendScan posts a package scan report.
func (c *Client) SendScan(ctx context.Context, r *api.ScanReport) error {
	if c.Identity() == nil {
		return ErrNotEnrolled
	}
	return c.do(ctx, "/api/agent/scan", r, nil)
}

// SendInventory sends the host's hardware and software.
func (c *Client) SendInventory(ctx context.Context, inv *api.Inventory) error {
	if c.Identity() == nil {
		return ErrNotEnrolled
	}
	return c.do(ctx, "/api/agent/inventory", inv, nil)
}

// SendProgress reports a running job's output so far.
func (c *Client) SendProgress(ctx context.Context, p api.JobProgress) error {
	if c.Identity() == nil {
		return ErrNotEnrolled
	}
	return c.do(ctx, "/api/agent/progress", p, nil)
}

// --- helpers ---

func fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

func newKeyAndCSR() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "minirmm-agent"}}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func encodeKey(k *ecdsa.PrivateKey) []byte {
	der, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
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

// MaxUpdateSize caps an agent binary download.
const MaxUpdateSize = 128 << 20

// download receives a binary body (the agent update) into a file; the
// signed manifest and signature come in headers.
type download struct {
	f         *os.File
	manifest  []byte
	signature []byte
	quiet     *time.Timer // ends the download when nothing arrives
}

// downloadQuiet is how long a download may stand still.
var downloadQuiet = 60 * time.Second

var errQuiet = errors.New("the download stood still for too long")

// quietErr names the reason of a download that was given up.
func quietErr(ctx context.Context, err error) error {
	if err != nil && errors.Is(context.Cause(ctx), errQuiet) {
		return errQuiet
	}
	return err
}

// Read passes on what arrives and starts the wait again.
type arriving struct {
	r     io.Reader
	quiet *time.Timer
}

func (a arriving) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.quiet.Reset(downloadQuiet)
	}
	return n, err
}

func (d *download) receive(resp *http.Response) error {
	var err error
	if d.manifest, err = base64.StdEncoding.DecodeString(resp.Header.Get(api.HeaderUpdateManifest)); err != nil || len(d.manifest) == 0 {
		return errors.New("update: the server sent no manifest")
	}
	d.signature = []byte(resp.Header.Get(api.HeaderUpdateSignature))
	// A retry over the other transport starts the file again.
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := d.f.Truncate(0); err != nil {
		return err
	}
	n, err := io.Copy(d.f, io.LimitReader(arriving{resp.Body, d.quiet}, MaxUpdateSize+1))
	if err != nil {
		return err
	}
	if n > MaxUpdateSize {
		return errors.New("update: binary larger than the agent accepts")
	}
	return d.f.Sync()
}

// DownloadUpdate fetches the binary for an update-agent job into f and
// returns the signed manifest and signature (base64) the server sent. The
// caller verifies them; the server is not trusted for that.
func (c *Client) DownloadUpdate(ctx context.Context, r api.UpdateRequest, f *os.File) (manifest, signature []byte, err error) {
	dl := &download{f: f}
	if err := c.do(ctx, "/api/agent/update", r, dl); err != nil {
		return nil, nil, err
	}
	return dl.manifest, dl.signature, nil
}
