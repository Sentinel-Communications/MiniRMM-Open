package httpd_test

import (
	"crypto/x509"
	"io"
	"log/slog"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	agentcfg "github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
)

func x509Pool(ts *testServer) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ts.ca.Root())
	return p
}

// agentCfgs keeps each test agent's config so tests can change it (the
// client reads cfg.Server on every request).
var agentCfgs = map[*client.Client]*agentcfg.Config{}

func stateDirOf(t *testing.T, c *client.Client) string { return agentCfgs[c].StateDir }

// breakLAN points the agent at a closed port, as if the LAN path were down.
func breakLAN(c *client.Client) { agentCfgs[c].Server = "127.0.0.1:1" }

func fixLAN(c *client.Client, ts *testServer) { agentCfgs[c].Server = ts.agentAddr }

func hexSerial(c *client.Client) string { return pki.SerialHex(c.Identity().Leaf().SerialNumber) }

func newTunnelAgent(t *testing.T, ts *testServer, id, secret string) *client.Client {
	return newTunnelAgentFP(t, ts, id, secret, ts.ca.RootFingerprint())
}

// newTunnelAgentFP makes an agent with no LAN address, tunnel only.
func newTunnelAgentFP(t *testing.T, ts *testServer, id, secret, fp string) *client.Client {
	t.Helper()
	cfg := agentcfg.Defaults()
	cfg.Transport = "tunnel"
	cfg.CAFingerprint = fp
	cfg.StateDir = t.TempDir()
	cfg.TunnelURL, cfg.TunnelClientID, cfg.TunnelClientSecret = ts.tunnelURL, id, secret
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(&cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	c.SetTunnelRootCAs(ts.tunnelCA)
	agentCfgs[c] = &cfg
	return c
}
