package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/release"
)

func TestReleaseKeys(t *testing.T) {
	key := func() string {
		p, _, _ := ed25519.GenerateKey(rand.Reader)
		return base64.StdEncoding.EncodeToString(p)
	}
	a, b := key(), key()
	dir := t.TempDir()
	load := func(yaml string) (*Config, error) {
		p := filepath.Join(dir, "server.yaml")
		if err := os.WriteFile(p, []byte("data_dir: "+dir+"\n"+yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(p)
	}
	for name, y := range map[string]string{
		"one key (as before 0.17)": "release_pubkey: " + a + "\n",
		"comma-separated":          "release_pubkey: \"" + a + "," + b + "\"\n",
		"YAML list":                "release_pubkey:\n  - " + a + "\n  - " + b + "\n",
	} {
		c, err := load(y)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		keys, err := release.ParsePublicKeys(string(c.ReleasePubKey))
		want := 2
		if strings.HasPrefix(name, "one") {
			want = 1
		}
		if err != nil || len(keys) != want {
			t.Errorf("%s: %d keys, %v", name, len(keys), err)
		}
	}
	for name, y := range map[string]string{
		"broken key in a list": "release_pubkey:\n  - " + a + "\n  - nope\n",
		"broken key":           "release_pubkey: nope\n",
		"a map":                "release_pubkey:\n  key: " + a + "\n",
	} {
		if _, err := load(y); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
