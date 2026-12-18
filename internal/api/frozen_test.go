package api

// The agent self-update path is FROZEN: every agent ever released uses it,
// so a server must keep serving it in exactly this shape. This test pins
// the wire format; if it fails, the change breaks old agents (make it
// additive instead).

import (
	"encoding/json"
	"testing"
)

func TestFrozenUpdatePath(t *testing.T) {
	pins := map[string]string{
		HeaderAgentID:         "X-MiniRMM-Agent",
		HeaderProtocol:        "X-MiniRMM-Protocol",
		HeaderUpdateManifest:  "X-MiniRMM-Manifest",
		HeaderUpdateSignature: "X-MiniRMM-Signature",
		ParamVersion:          "version",
		ParamPlatform:         "platform",
		JobDone:               "done",
		JobFailed:             "failed",
	}
	for got, want := range pins {
		if got != want {
			t.Errorf("frozen constant changed: %q, was %q", got, want)
		}
	}
	b, _ := json.Marshal(UpdateRequest{JobID: "j", Version: "1.2.3", Platform: "linux/amd64"})
	if string(b) != `{"job_id":"j","version":"1.2.3","platform":"linux/amd64"}` {
		t.Errorf("UpdateRequest wire format changed: %s", b)
	}
	b, _ = json.Marshal(Job{ID: "j", Type: "update-agent", Attempt: 1, Params: map[string]string{"version": "1.2.3"}})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"id", "type", "attempt", "params"} {
		if _, ok := m[k]; !ok {
			t.Errorf("Job lost field %q: %s", k, b)
		}
	}
	b, _ = json.Marshal(JobResult{})
	m = nil
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"job_id", "attempt", "status", "output"} {
		if _, ok := m[k]; !ok {
			t.Errorf("JobResult lost field %q: %s", k, b)
		}
	}
}
