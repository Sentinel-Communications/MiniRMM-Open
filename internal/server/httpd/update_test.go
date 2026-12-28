package httpd_test

// Agent self-update: release intake, update-agent jobs, download, agent-side
// verification, confirmation by the new binary and rollback.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/releases"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

var testReleasePriv, testReleasePub = func() (ed25519.PrivateKey, string) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return priv, base64.StdEncoding.EncodeToString(pub)
}()

// fakeBinary is a "binary" whose `version` output the test Smoke reads
// back from its content.
func fakeBinary(version string) []byte { return []byte("bin-" + version) }

func signRelease(t *testing.T, key ed25519.PrivateKey, version, platform string, bin []byte) (man, sig []byte) {
	t.Helper()
	man, err := release.Build(bytes.NewReader(bin), version, platform, api.ProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	return man, release.Sign(key, man)
}

func (b *browser) upload(path string, files map[string][]byte) *http.Response {
	b.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", b.csrf)
	for name, data := range files {
		fw, _ := mw.CreateFormFile(name, name)
		_, _ = fw.Write(data)
	}
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, b.base+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", b.base)
	resp, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	b.note(string(body))
	return resp
}

type updEnv struct {
	ts     *testServer
	b      *browser
	c      *client.Client
	id     string
	exe    string
	guards []*selfupdate.State
	pub    string // the agent's trusted keys; default testReleasePub
}

func (e *updEnv) agentAt(t *testing.T, version string) *agent.Agent {
	t.Helper()
	a, err := agent.New(agentCfgs[e.c], slog.New(slog.NewTextHandler(io.Discard, nil)), version,
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return &aptSim{}, nil }),
		agent.WithUpdater(agent.Updater{
			PublicKey: cmp.Or(e.pub, testReleasePub), Exe: e.exe, Service: selfupdate.ServiceSystemd,
			StartGuard: func(st *selfupdate.State) error { e.guards = append(e.guards, st); return nil },
			Smoke: func(_ context.Context, p string) (string, error) {
				b, err := os.ReadFile(p)
				return "minirmm-agent " + strings.TrimPrefix(string(b), "bin-"), err
			},
		}))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e *updEnv) importRelease(t *testing.T, version string) {
	t.Helper()
	bin := fakeBinary(version)
	man, sig := signRelease(t, testReleasePriv, version, agent.Platform(), bin)
	r := e.b.upload("/updates/upload", map[string][]byte{"binary": bin, "manifest": man, "signature": sig})
	if f := flashOf(r); !strings.HasPrefix(f, "Imported "+version) {
		t.Fatalf("import %s: %s", version, f)
	}
}

func (e *updEnv) lastJob(t *testing.T) *store.JobRow {
	t.Helper()
	js, err := e.ts.st.ListAllJobs(serverCtx, store.JobFilter{AgentID: e.id, Type: "update-agent"}, 1)
	if err != nil || len(js) == 0 {
		t.Fatalf("no update job: %v", err)
	}
	j, err := e.ts.st.GetJob(serverCtx, js[0].ID) // lists have no output
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAgentSelfUpdate(t *testing.T) {
	needsServer(t, "the releases' audit entries")
	ts := startServer(t)
	ctx := serverCtx
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("0.6.0")); err != nil {
		t.Fatal(err)
	}
	e := &updEnv{ts: ts, b: b, c: c, id: c.Identity().AgentID, exe: filepath.Join(t.TempDir(), "minirmm-agent")}
	if err := os.WriteFile(e.exe, fakeBinary("0.6.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := stateDirOf(t, c)
	ag := e.agentAt(t, "0.6.0")
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	queue := func() string {
		r, _ := b.post("/hosts/"+e.id+"/jobs", url.Values{"action": {"update-agent"}})
		return flashOf(r)
	}

	// No release yet.
	if f := queue(); !strings.Contains(f, "no release for "+agent.Platform()) {
		t.Fatalf("no release: %s", f)
	}
	// Intake refuses a release signed with another key, and a binary
	// that does not match its manifest.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	man, sig := signRelease(t, otherKey, "0.6.1", agent.Platform(), fakeBinary("0.6.1"))
	r := b.upload("/updates/upload", map[string][]byte{"binary": fakeBinary("0.6.1"), "manifest": man, "signature": sig})
	if f := flashOf(r); !strings.Contains(f, "bad signature") {
		t.Fatalf("other key: %s", f)
	}
	man, sig = signRelease(t, testReleasePriv, "0.6.1", agent.Platform(), fakeBinary("0.6.1"))
	r = b.upload("/updates/upload", map[string][]byte{"binary": []byte("bin-0.6.1-evil"), "manifest": man, "signature": sig})
	if f := flashOf(r); !strings.Contains(f, "does not match") && !strings.Contains(f, "bytes") {
		t.Fatalf("swapped binary: %s", f)
	}
	e.importRelease(t, "0.6.1")
	if _, body := b.get("/updates"); !strings.Contains(body, "update available") || !strings.Contains(body, "0.6.1") {
		t.Fatal("updates page")
	}
	// The download endpoint serves only an open update job of this agent.
	f, _ := os.CreateTemp(t.TempDir(), "dl")
	if _, _, err := c.DownloadUpdate(ctx, api.UpdateRequest{JobID: "nope", Version: "0.6.1", Platform: agent.Platform()}, f); !client.IsStatus(err, http.StatusForbidden) {
		t.Fatalf("download without job: %v", err)
	}

	// Update all outdated agents: the old agent downloads, verifies,
	// swaps and starts the guard; the job stays open.
	r, _ = b.post("/updates/all", url.Values{})
	if f := flashOf(r); !strings.HasPrefix(f, "Queued agent updates on 1 host.") {
		t.Fatalf("update all: %s", f)
	}
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if read(t, e.exe) != "bin-0.6.1" || read(t, e.exe+".prev") != "bin-0.6.0" || len(e.guards) != 1 {
		t.Fatalf("not installed: exe %q guards %d", read(t, e.exe), len(e.guards))
	}
	if j := e.lastJob(t); !j.Open() {
		t.Fatalf("job closed before the new binary confirmed: %s", j.Status)
	}
	// The new binary starts, checks in and confirms.
	ag2 := e.agentAt(t, "0.6.1")
	if err := ag2.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	j := e.lastJob(t)
	if j.Status != api.JobDone || !strings.Contains(j.Output, "updated from 0.6.0 to 0.6.1") || !strings.Contains(j.Output, "signature OK") {
		t.Fatalf("job %s:\n%s", j.Status, j.Output)
	}
	if a, _ := ts.st.GetAgent(ctx, e.id); a.AgentVersion != "0.6.1" {
		t.Fatalf("agent version %s", a.AgentVersion)
	}
	if st, _ := selfupdate.Load(stateDir); st != nil {
		t.Fatal("update state not cleared")
	}
	if f := queue(); !strings.Contains(f, "already on 0.6.1") {
		t.Fatalf("up to date: %s", f)
	}

	// Rollback: the new binary never checks in, the guard restores the
	// old one, and the old one reports the job failed.
	e.importRelease(t, "0.6.2")
	if f := queue(); !strings.Contains(f, "queued") {
		t.Fatalf("queue 0.6.2: %s", f)
	}
	if err := ag2.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if read(t, e.exe) != "bin-0.6.2" {
		t.Fatal("0.6.2 not installed")
	}
	if _, ok, err := selfupdate.Restore(stateDir, "the new agent 0.6.2 did not check in within 5m0s"); !ok || err != nil {
		t.Fatalf("restore: %v %v", ok, err)
	}
	if read(t, e.exe) != "bin-0.6.1" {
		t.Fatal("not restored")
	}
	// The old process, still running (the restart failed), notices too.
	if err := ag2.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if j := e.lastJob(t); j.Status != api.JobFailed || !strings.Contains(j.Output, "rolled-back") {
		t.Fatalf("old process after rollback: %s", j.Status)
	}
	ag3 := e.agentAt(t, "0.6.1")
	if err := ag3.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if j := e.lastJob(t); j.Status != api.JobFailed || !strings.Contains(j.Output, "rolled-back: the new agent 0.6.2 did not check in") {
		t.Fatalf("rollback job %s:\n%s", j.Status, j.Output)
	}

	// A release tampered with on the server is refused by the agent.
	e.importRelease(t, "0.6.3")
	rel, _ := ts.st.GetRelease(ctx, "0.6.3", agent.Platform())
	if err := os.WriteFile(releases.Path(ts.dataDir, rel.SHA256), []byte("bin-0.6.4"), 0o640); err != nil {
		t.Fatal(err)
	}
	if f := queue(); !strings.Contains(f, "queued") {
		t.Fatalf("queue 0.6.3: %s", f)
	}
	if err := ag3.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if j := e.lastJob(t); j.Status != api.JobFailed || !strings.Contains(j.Output, "does not match the manifest") || read(t, e.exe) != "bin-0.6.1" {
		t.Fatalf("tampered: %s exe %q\n%s", j.Status, read(t, e.exe), j.Output)
	}

	// Withdrawn releases are not offered.
	b.post("/updates/0.6.3/withdraw", url.Values{})
	b.post("/updates/0.6.2/withdraw", url.Values{})
	if f := queue(); !strings.Contains(f, "already on 0.6.1") {
		t.Fatalf("after withdraw: %s", f)
	}
	_, body := b.get("/audit")
	for _, w := range []string{"release.import", "release.withdraw", "type=update-agent"} {
		if !strings.Contains(body, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}

// TestAgentUpdateSeveralKeys: an agent that trusts several release keys
// takes a release signed by any of them; one that doesn't trust the
// signing key refuses it and keeps running its own binary.
func TestAgentUpdateSeveralKeys(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("0.6.0")); err != nil {
		t.Fatal(err)
	}
	e := &updEnv{ts: ts, b: b, c: c, id: c.Identity().AgentID, exe: filepath.Join(t.TempDir(), "minirmm-agent")}
	if err := os.WriteFile(e.exe, fakeBinary("0.6.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.importRelease(t, "0.6.1") // signed with testReleasePriv
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	other := base64.StdEncoding.EncodeToString(otherPub)

	// Trusts only another key: refused, nothing replaced.
	e.pub = other
	ag := e.agentAt(t, "0.6.0")
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := b.post("/updates/all", url.Values{}); !strings.HasPrefix(flashOf(r), "Queued agent updates on 1 host.") {
		t.Fatalf("queue: %s", flashOf(r))
	}
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if j := e.lastJob(t); j.Open() || !strings.Contains(j.Output, "bad signature") || read(t, e.exe) != "bin-0.6.0" || len(e.guards) != 0 {
		t.Fatalf("untrusted key: open %v exe %q\n%s", j.Open(), read(t, e.exe), j.Output)
	}

	// Trusts the other key and the signing key: installed.
	e.pub = other + "," + testReleasePub
	ag = e.agentAt(t, "0.6.0")
	if r, _ := b.post("/updates/all", url.Values{}); !strings.HasPrefix(flashOf(r), "Queued agent updates on 1 host.") {
		t.Fatalf("queue again: %s", flashOf(r))
	}
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if read(t, e.exe) != "bin-0.6.1" || len(e.guards) != 1 {
		t.Fatalf("not installed with two keys: exe %q guards %d\n%s", read(t, e.exe), len(e.guards), e.lastJob(t).Output)
	}
}
