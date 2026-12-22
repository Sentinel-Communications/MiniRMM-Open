// Package citest checks the GitHub workflows for the rules that keep the
// release signing key safe. It has no code of its own.
package citest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type step struct {
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
	With map[string]any    `yaml:"with"`
}

type job struct {
	If          string            `yaml:"if"`
	Needs       any               `yaml:"needs"`
	Environment any               `yaml:"environment"`
	Permissions map[string]string `yaml:"permissions"`
	Steps       []step            `yaml:"steps"`
}

type workflow struct {
	Permissions any            `yaml:"permissions"`
	Jobs        map[string]job `yaml:"jobs"`
}

var pinned = regexp.MustCompile(`^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$`)

func TestWorkflows(t *testing.T) {
	files, _ := filepath.Glob("../../.github/workflows/*.yml")
	if len(files) < 2 {
		t.Fatalf("workflows not found: %v", files)
	}
	uses, runs := 0, 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var w workflow
		if err := yaml.Unmarshal(b, &w); err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		name := filepath.Base(f)
		if w.Permissions == nil {
			t.Errorf("%s: no top-level permissions (the default token can write)", name)
		}
		for jn, j := range w.Jobs {
			if j.Needs == nil && !strings.Contains(j.If, "github.repository == 'Sentinel-Communications/MiniRMM-Open'") {
				t.Errorf("%s/%s: first jobs must run only in the public repository", name, jn)
			}
			for i, s := range j.Steps {
				where := name + "/" + jn + " step " + s.Name
				if s.Name == "" {
					where = name + "/" + jn + " step " + string(rune('1'+i))
				}
				if s.Uses != "" {
					uses++
				}
				if s.Run != "" {
					runs++
				}
				if s.Uses != "" && !pinned.MatchString(s.Uses) {
					t.Errorf("%s: %q is not pinned to a full commit", where, s.Uses)
				}
				// Values from the event go through env, never straight into
				// a shell command (script injection).
				if strings.Contains(s.Run, "${{") {
					t.Errorf("%s: ${{ }} inside run", where)
				}
				for k, v := range s.Env {
					if strings.Contains(v, "secrets.") && !(name == "release.yml" && jn == "sign" && k == "RELEASE_KEY") {
						t.Errorf("%s: secret in env %s: only the sign job may use the release key", where, k)
					}
				}
				if s.Uses != "" && strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
					t.Errorf("%s: checkout must not keep the token (persist-credentials: false)", where)
				}
			}
		}
		if name == "release.yml" {
			if j := w.Jobs["sign"]; j.Environment != "release" {
				t.Errorf("release.yml: sign must run in the protected release environment, not %v", j.Environment)
			}
			for jn, j := range w.Jobs {
				if jn != "publish" && j.Permissions["contents"] == "write" {
					t.Errorf("release.yml/%s: only publish may write contents", jn)
				}
			}
		}
	}
	if uses < 10 || runs < 8 {
		t.Errorf("only %d actions and %d run steps parsed: the checks above saw too little", uses, runs)
	}
	// No other workflow file mentions the secret.
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if filepath.Base(f) != "release.yml" && strings.Contains(string(b), "RELEASE_KEY") {
			t.Errorf("%s mentions RELEASE_KEY", f)
		}
	}
}

// Every job builds with one exact Go version: go.mod's names only the
// language version, and its first release lacks later security fixes.
func TestWorkflowGoVersion(t *testing.T) {
	seen := ""
	for _, f := range []string{"release.yml", "test.yml"} {
		b, err := os.ReadFile("../../.github/workflows/" + f)
		if err != nil {
			t.Fatal(err)
		}
		setups := strings.Count(string(b), "actions/setup-go@")
		vs := regexp.MustCompile(`go-version: '(\d+\.\d+\.\d+)'`).FindAllStringSubmatch(string(b), -1)
		if setups == 0 || len(vs) != setups {
			t.Fatalf("%s: %d setup-go steps, %d exact versions", f, setups, len(vs))
		}
		for _, v := range vs {
			if seen == "" {
				seen = v[1]
			}
			if v[1] != seen || strings.HasSuffix(v[1], ".0") {
				t.Errorf("%s builds with Go %s (others: %s)", f, v[1], seen)
			}
		}
	}
}
