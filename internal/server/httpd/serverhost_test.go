package httpd_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
)

// The test agents run on the machine running the tests, which may have a
// MiniRMM server installed: only the tests below say it does.
func init() { agent.ServerMarkers = nil }

// The dashboard never opens a console on the server's own machine, even
// when the host and the server both allow consoles.
func TestServerHostNoConsole(t *testing.T) {
	e := setupM15(t, false)
	a, err := e.ts.st.GetAgent(context.Background(), e.id)
	if err != nil || a.MachineID == "" {
		t.Skip("no machine ID here")
	}
	t.Cleanup(httpd.SetOwnMachineID(a.MachineID))
	if _, body := e.b.get("/hosts/" + e.id); strings.Contains(body, "Open console as") {
		t.Error("the server's own host offers a console")
	}
	if r, _ := e.b.post("/hosts/"+e.id+"/console", map[string][]string{"code": {e.code()}}); !strings.Contains(flashOf(r), "runs the MiniRMM server") {
		t.Errorf("console: %q", flashOf(r))
	}
}

// An agent on a machine with the server installed refuses consoles and
// scripts, whatever its agent.yaml says, and tells the server so.
func TestAgentOnServerRefuses(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	agent.ServerMarkers = []string{marker}
	t.Cleanup(func() { agent.ServerMarkers = nil })
	ts, _ := m9Setup(t)
	ctx := context.Background()
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "x", 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("0.18.0")); err != nil {
		t.Fatal(err)
	}
	cfg := agentCfgs[c]
	on := true
	cfg.RemoteConsole.Enabled, cfg.Scripts.Enabled = &on, &on
	ag, err := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "0.18.0",
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return &aptSim{}, nil }))
	if err != nil {
		t.Fatal(err)
	}
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	a, _ := ts.st.GetAgent(ctx, c.Identity().AgentID)
	if a.ConsoleMode != api.ConsoleOff || a.ScriptsMode != api.ScriptsOff {
		t.Errorf("console %q, scripts %q", a.ConsoleMode, a.ScriptsMode)
	}
	if *cfg.RemoteConsole.Enabled != true {
		t.Error("the agent changed the caller's config")
	}
}
