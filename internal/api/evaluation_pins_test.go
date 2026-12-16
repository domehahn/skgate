package api

import (
	"strings"
	"testing"
)

// Both authorizations of the pair carry exactly the binaries policy.evaluation pins.
func TestEvaluationAuthorizationsCarryThePinnedExecutables(t *testing.T) {
	f := newEvalFixture(t, nil)
	code, out, raw := f.issue(evalIssuerTok, evalReq())
	if code != 200 {
		t.Fatalf("issue: %d %v", code, raw)
	}
	for _, p := range []evalPayload{f.open(t, out.RunnerAuthorization), f.open(t, out.SkrunAuthorization)} {
		if len(p.Capabilities.Executables) != 1 || p.Capabilities.Executables[0].Name != "sh" || p.Capabilities.Executables[0].SHA256 != "sha256:"+strings.Repeat("e", 64) {
			t.Fatalf("executables: %+v", p.Capabilities.Executables)
		}
	}
}
