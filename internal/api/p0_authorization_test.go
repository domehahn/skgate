package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
)

const treeDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func decisionWithTree(t *testing.T, mutatePolicy func(*policy.Policy)) authFixture {
	t.Helper()
	s, priv, signer := newServer(t, true)
	s.authenticator.RegisterAPIToken(runnerTok, auth.RoleRunner)
	s.authenticator.RegisterAPIToken(authzTok, auth.RoleAuthorizer)
	if mutatePolicy != nil {
		mutatePolicy(&s.evaluator.Policy)
	}
	ev := testutil.Clean(digestA, time.Now())
	ev.Subject.TreeDigest = treeDigest
	body := admission.EvaluationRequest{
		Subject:     admission.ArtifactSubject{Name: "skill", Version: "1.0.0", Digest: digestA},
		Environment: "prod",
		Evidence:    admission.Evidence{SubjectDigest: digestA, SecurityEvidence: testutil.Sign(ev, priv, "ev-1")},
	}
	rr := do(s, "POST", "/api/v1/evaluate", adminTok, body)
	var dec admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &dec)
	if dec.SignedDecision == nil {
		t.Fatalf("no signed ALLOW decision: %s %v", dec.Decision, dec.Reasons)
	}
	return authFixture{s, priv, signer, dec}
}

func (f authFixture) issueRun(t *testing.T, run string) contract.AuthorizationPayload {
	t.Helper()
	_, p := f.issueOK(t, run)
	return p
}

func TestAuthorizationCarriesTreeDigestAndPackageDigest(t *testing.T) {
	f := decisionWithTree(t, nil)
	p := f.issueRun(t, "run-tree")
	if p.ArtifactDigest != treeDigest || p.PackageDigest != digestA || p.RuntimePolicy.ArtifactDigest != treeDigest {
		t.Fatalf("artifact_digest must be the tree digest (skrun binds it), package_digest the archive: %+v", p)
	}
	// revocation, consumption and status stay keyed by the admitted (package) digest
	code, m := f.consume(p.AuthorizationID, cbody("run-tree", attempt1), runnerTok)
	if code != 200 {
		t.Fatalf("consume with the admission digest: %d %v", code, m)
	}
	body := cbody("run-tree", attempt2)
	body["artifact_digest"] = treeDigest
	if code, _ := f.consume(p.AuthorizationID, body, runnerTok); code == 200 {
		t.Fatal("consumption bound to the tree digest instead of the admitted digest")
	}
}

func TestExecutablePinsAreSignedIntoTheAuthorization(t *testing.T) {
	pin := policy.ExecutablePin{Path: "/usr/bin/git", SHA256: "sha256:" + strings.Repeat("a", 64)}
	f := decisionWithTree(t, func(p *policy.Policy) { p.Runtime.Executables = map[string]policy.ExecutablePin{"git": pin} })
	p := f.issueRun(t, "run-pin")
	if len(p.Executables) != 1 || p.Executables[0] != (contract.ExecutablePin{Command: "git", Path: pin.Path, SHA256: pin.SHA256}) {
		t.Fatalf("pins: %+v", p.Executables)
	}
}

func TestUnpinnedCommandIsIssuedWithoutPinWhenNotRequired(t *testing.T) {
	g := decisionWithTree(t, func(p *policy.Policy) {
		p.Runtime.Executables = map[string]policy.ExecutablePin{"git": {Path: "/usr/bin/git"}}
	})
	_, p := g.issueOK(t, "run-np2")
	if len(p.Executables) != 1 || p.Executables[0].Command != "git" {
		t.Fatalf("only git is pinned: %+v", p.Executables)
	}
}

// With the requirement on, a command without a pin is refused at issuance (policy.Validate refuses such a policy at load time; this checks the
// issuance-side guard independently).
func TestIssuanceRefusesACommandWithoutPinWhenRequired(t *testing.T) {
	f := decisionWithTree(t, func(p *policy.Policy) {
		p.Runtime.Executables = map[string]policy.ExecutablePin{"git": {Path: "/usr/bin/git"}}
		p.Runtime.RequireExecutablePins = true
		p.Runtime.AllowedCommands = []string{"git", "go"}
	})
	resp, _, raw := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-np3", "commands": []string{"go"}})
	if resp.StatusCode != 403 || !strings.Contains(string(mustJSON(raw)), "SKGATE-EXECUTABLE-NOT-PINNED") {
		t.Fatalf("%d %v", resp.StatusCode, raw)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
