package httpd_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
)

// The daily GitHub check notes a newer server release; an admin with an
// authenticator code asks for it, and the server only writes the version
// for the root side to pick up.
func TestServerUpgradeFromDashboard(t *testing.T) {
	ts, b := m9Setup(t)
	oldV := httpd.Version
	httpd.Version = "0.18.1"
	t.Cleanup(func() { httpd.Version = oldV })
	statusDir := filepath.Join(t.TempDir(), "minirmm-upgrade")
	t.Cleanup(httpd.SetUpgradeStatusDir(statusDir))
	req := filepath.Join(ts.dataDir, "upgrade-request")
	code := func() string {
		_, _ = ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
		c, _ := auth.TOTPCode(b.secret, auth.TOTPStep(time.Now()))
		return c
	}

	full := []string{"SHA256SUMS", "SHA256SUMS.sig", "install-server.sh", "minirmm-server-linux-amd64"}
	tags := map[string][]string{
		"v0.18.1":        full,
		"v0.19.0":        full,
		"v0.20.0":        {"SHA256SUMS", "minirmm-server-linux-amd64"}, // not installable: unsigned
		"v0.21.0-beta.1": full,                                         // not a plain release
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/minirmm/releases" {
			http.NotFound(w, r)
			return
		}
		var rels []map[string]any
		for tag, names := range tags {
			var assets []any
			for _, n := range names {
				assets = append(assets, map[string]any{"name": n, "size": 1, "browser_download_url": "https://example.invalid/" + n})
			}
			rels = append(rels, map[string]any{"tag_name": tag, "assets": assets})
		}
		_ = json.NewEncoder(w).Encode(rels)
	}))
	defer srv.Close()
	ts.srv.SetGitHubClient(srv.Client())

	// Before any check, the page says how to hear of new versions.
	if _, body := b.get("/updates"); !strings.Contains(body, "This server runs 0.18.1.") || !strings.Contains(body, "Turn on the GitHub check") {
		t.Fatal("server card before a check")
	}
	b.post("/updates/github", url.Values{"enabled": {"1"}, "repo": {"acme/minirmm"}})
	ghSetAPI(t, ts, srv.URL)
	if r, _ := b.post("/updates/github", url.Values{"check": {"1"}}); !strings.Contains(flashOf(r), "server 0.19.0 is available") {
		t.Fatalf("check: %q", flashOf(r))
	}
	// Not set up on this machine: no button.
	_, body := b.get("/updates")
	if !strings.Contains(body, "MiniRMM 0.19.0 is available on GitHub.") || !strings.Contains(body, "aren't set up here") || strings.Contains(body, "Upgrade the server to") {
		t.Fatalf("page without the root side: %s", between(body, `id="server"`, "</section>"))
	}
	if r, _ := b.post("/updates/server", url.Values{"version": {"0.19.0"}, "code": {code()}}); !strings.Contains(flashOf(r), "aren't set up") {
		t.Errorf("without the root side: %q", flashOf(r))
	}
	if err := os.Mkdir(statusDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, body := b.get("/updates"); !strings.Contains(body, "Upgrade the server to 0.19.0") {
		t.Fatal("no upgrade button")
	}
	// Refused: another version, a wrong code.
	if r, _ := b.post("/updates/server", url.Values{"version": {"0.20.0"}, "code": {code()}}); !strings.Contains(flashOf(r), "Nothing to upgrade to") {
		t.Errorf("other version: %q", flashOf(r))
	}
	if r, _ := b.post("/updates/server", url.Values{"version": {"0.19.0"}, "code": {"000000"}}); !strings.Contains(flashOf(r), "Wrong or already used") {
		t.Errorf("wrong code: %q", flashOf(r))
	}
	if _, err := os.Stat(req); err == nil {
		t.Fatal("a refused request was written")
	}
	// Asked for: only the version is written, for root to pick up.
	if r, _ := b.post("/updates/server", url.Values{"version": {"0.19.0"}, "code": {code()}}); !strings.Contains(flashOf(r), "Upgrade to 0.19.0 asked for") {
		t.Fatalf("request: %q", flashOf(r))
	}
	if got, _ := os.ReadFile(req); string(got) != "0.19.0\n" {
		t.Fatalf("request file %q", got)
	}
	if fi, _ := os.Stat(req); fi.Mode().Perm() != 0o600 {
		t.Errorf("request mode %v", fi.Mode())
	}
	if _, body := b.get("/updates"); !strings.Contains(body, "Upgrade to 0.19.0 asked for: waiting") || strings.Contains(body, "Upgrade the server to") {
		t.Error("page while pending")
	}
	if r, _ := b.post("/updates/server", url.Values{"version": {"0.19.0"}, "code": {code()}}); !strings.Contains(flashOf(r), "already waiting") {
		t.Errorf("twice: %q", flashOf(r))
	}
	// The root side's report shows; a failure is marked.
	os.Remove(req)
	st := "state=failed\nversion=0.19.0\ntime=" + "1766200000" + "\nmessage=no encrypted backup is configured\n"
	os.WriteFile(filepath.Join(statusDir, "status"), []byte(st), 0o644)
	if _, body := b.get("/updates"); !strings.Contains(body, "failed: no encrypted backup is configured") {
		t.Error("failed status not shown")
	}
	if a := auditWith(t, ts, "server.upgrade.request"); a == "" || !strings.Contains(a, "from=0.18.1 to=0.19.0") {
		t.Errorf("audit: %q", a)
	}
	// Once on 0.19.0, nothing more to offer.
	httpd.Version = "0.19.0"
	if _, body := b.get("/updates"); !strings.Contains(body, "up to date with GitHub") || strings.Contains(body, "Upgrade the server to") {
		t.Error("offered the running version")
	}
}

// auditWith returns the detail of the latest audit entry with this action.
func auditWith(t *testing.T, ts *testServer, action string) string {
	t.Helper()
	var d string
	_ = ts.st.DB().QueryRow(`SELECT detail FROM audit WHERE action = ? ORDER BY rowid DESC LIMIT 1`, action).Scan(&d)
	return d
}
