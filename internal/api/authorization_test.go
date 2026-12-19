package api

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
)

const (
	adminTok  = "admin-token-0123456789"
	runnerTok = "runner-token-0123456789"
	authzTok  = "authorizer-token-0123456789"
	attempt1  = "attempt-000000000001"
	attempt2  = "attempt-000000000002"
)

type authFixture struct {
	s      *Server
	priv   ed25519.PrivateKey
	signer *contract.Signer
	dec    admission.Decision
}

func newAuthFixture(t *testing.T) authFixture {
	t.Helper()
	s, priv, signer := newServer(t, true)
	s.authenticator.RegisterAPIToken(runnerTok, auth.RoleRunner)
	s.authenticator.RegisterAPIToken(authzTok, auth.RoleAuthorizer)
	rr := do(s, "POST", "/api/v1/evaluate", adminTok, evalBody(priv, digestA))
	var dec admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &dec)
	if dec.SignedDecision == nil {
		t.Fatalf("no signed ALLOW decision: %v", dec.Reasons)
	}
	return authFixture{s, priv, signer, dec}
}

func (f authFixture) issue(t *testing.T, tok string, body map[string]any) (*http.Response, authorizationResponse, map[string]any) {
	t.Helper()
	rr := do(f.s, "POST", "/api/v1/execution-authorizations", tok, body)
	var out authorizationResponse
	var raw map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	_ = json.Unmarshal(rr.Body.Bytes(), &raw)
	return rr.Result(), out, raw
}

func (f authFixture) issueOK(t *testing.T, run string) (authorizationResponse, contract.AuthorizationPayload) {
	t.Helper()
	resp, out, raw := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": run, "commands": []string{"git"}})
	if resp.StatusCode != 201 {
		t.Fatalf("issue: %d %v", resp.StatusCode, raw)
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(out.Envelope, &env); err != nil {
		t.Fatal(err)
	}
	var p contract.AuthorizationPayload
	if err := contract.VerifyEnvelope(env, contract.AuthorizationPayloadType, f.signer.PublicKey(), &p); err != nil {
		t.Fatalf("authorization does not verify: %v", err)
	}
	return out, p
}

func (f authFixture) consume(id string, body map[string]any, tok string) (int, map[string]any) {
	rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+id+"/consume", tok, body)
	var m map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &m)
	return rr.Code, m
}

func cbody(run, attempt string) map[string]any {
	return map[string]any{"run_id": run, "attempt_id": attempt, "artifact_digest": digestA, "environment": "prod"}
}

// A) the admission decision and B) the execution authorization are different signed objects; neither verifies as the other.
func TestAdmissionDecisionAndExecutionAuthorizationAreDistinct(t *testing.T) {
	f := newAuthFixture(t)
	out, p := f.issueOK(t, "run-1")
	if p.DecisionID != f.dec.DecisionID || p.ArtifactDigest != digestA || p.RunID != "run-1" || p.Environment != "prod" || p.Audience != "skrun" {
		t.Fatalf("authorization payload: %+v", p)
	}
	exp, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	iss, _ := time.Parse(time.RFC3339, p.IssuedAt)
	if d := exp.Sub(iss); d != DefaultAuthorizationTTL {
		t.Fatalf("default ttl = %s", d)
	}
	var authEnv attestation.DSSEEnvelope
	_ = json.Unmarshal(out.Envelope, &authEnv)
	if _, err := contract.Verify(authEnv, f.signer.PublicKey(), time.Now()); err == nil {
		t.Fatal("an execution authorization verified as an admission decision")
	}
	var dp contract.Payload
	if err := contract.VerifyEnvelope(*f.dec.SignedDecision, contract.AuthorizationPayloadType, f.signer.PublicKey(), &dp); err == nil {
		t.Fatal("an admission decision verified as an execution authorization")
	}
	if p.MaxUses != 1 {
		t.Fatalf("default max_uses = %d", p.MaxUses)
	}
}

func TestIssueRefusals(t *testing.T) {
	f := newAuthFixture(t)
	base := func() map[string]any {
		return map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-x", "commands": []string{"git"}}
	}
	mut := func(k string, v any) map[string]any { m := base(); m[k] = v; return m }
	cases := map[string]struct {
		body map[string]any
		want int
	}{
		"unknown decision":       {mut("decision_id", "nope"), 404},
		"command not admitted":   {mut("commands", []string{"git", "rm"}), 403},
		"no commands":            {mut("commands", []string{}), 400},
		"bad run id":             {mut("run_id", "../x y"), 400},
		"ttl beyond an hour":     {mut("ttl_seconds", 3601), 400},
		"too many uses":          {mut("max_uses", 11), 400},
		"unknown field (tenant)": {mut("tenant", "other"), 400},
		"unknown field (digest)": {mut("artifact_digest", "sha256:"+strings.Repeat("b", 64)), 400},
		"negative ttl":           {mut("ttl_seconds", -5), 400},
		"missing run id":         {mut("run_id", ""), 400},
		"missing decision id":    {mut("decision_id", ""), 400},
		"empty command":          {mut("commands", []string{""}), 403},
	}
	for name, c := range cases {
		if resp, _, raw := f.issue(t, authzTok, c.body); resp.StatusCode != c.want {
			t.Errorf("%s: got %d want %d (%v)", name, resp.StatusCode, c.want, raw)
		}
	}
}

func TestOnlyAllowDecisionsBecomeAuthorizations(t *testing.T) {
	f := newAuthFixture(t)
	// a DENY decision (unsigned evidence digest mismatch)
	req := evalBody(f.priv, digestA)
	req.Subject.Digest = "sha256:" + strings.Repeat("d", 64)
	rr := do(f.s, "POST", "/api/v1/evaluate", adminTok, req)
	var deny admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &deny)
	if deny.Decision == admission.Allow {
		t.Fatal("setup: expected a non-ALLOW decision")
	}
	if resp, _, _ := f.issue(t, authzTok, map[string]any{"decision_id": deny.DecisionID, "run_id": "run-d", "commands": []string{"git"}}); resp.StatusCode != 403 {
		t.Fatalf("authorization from a %s decision: %d", deny.Decision, resp.StatusCode)
	}
	// revoked artifact
	do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": digestA, "environment": "prod"})
	if resp, _, _ := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-r", "commands": []string{"git"}}); resp.StatusCode != 403 {
		t.Fatalf("authorization for a revoked artifact: %d", resp.StatusCode)
	}
}

func TestExpiredDecisionAndChangedPolicyAreRefused(t *testing.T) {
	f := newAuthFixture(t)
	f.s.evaluator.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if resp, _, _ := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-e", "commands": []string{"git"}}); resp.StatusCode != 403 {
		t.Fatalf("expired decision: %d", resp.StatusCode)
	}
	f = newAuthFixture(t)
	f.s.evaluator.Policy.Runtime.AllowNetwork = true // the policy changed after admission
	if resp, _, _ := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-p", "commands": []string{"git"}}); resp.StatusCode != 409 {
		t.Fatalf("changed policy: %d", resp.StatusCode)
	}
}

func TestAuthorizationLifetimeNeverOutlivesTheDecision(t *testing.T) {
	f := newAuthFixture(t)
	f.s.evaluator.Now = func() time.Time { return f.dec.ExpiresAt.Add(-30 * time.Second) }
	resp, out, raw := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-l", "commands": []string{"git"}, "ttl_seconds": 3600})
	if resp.StatusCode != 201 {
		t.Fatalf("%d %v", resp.StatusCode, raw)
	}
	var env attestation.DSSEEnvelope
	_ = json.Unmarshal(out.Envelope, &env)
	var p contract.AuthorizationPayload
	_ = contract.VerifyEnvelope(env, contract.AuthorizationPayloadType, f.signer.PublicKey(), &p)
	if exp, _ := time.Parse(time.RFC3339, p.ExpiresAt); exp.After(f.dec.ExpiresAt) {
		t.Fatalf("authorization expires %s after the decision %s", exp, f.dec.ExpiresAt)
	}
}

func TestRolesAreSeparatedForAuthorizations(t *testing.T) {
	f := newAuthFixture(t)
	body := map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-1", "commands": []string{"git"}}
	if resp, _, _ := f.issue(t, runnerTok, body); resp.StatusCode != 403 {
		t.Fatalf("a runner issued an authorization: %d", resp.StatusCode)
	}
	if resp, _, _ := f.issue(t, "", body); resp.StatusCode != 401 {
		t.Fatalf("anonymous issue: %d", resp.StatusCode)
	}
	out, _ := f.issueOK(t, "run-1")
	if code, _ := f.consume(out.AuthorizationID, cbody("run-1", attempt1), authzTok); code != 403 {
		t.Fatalf("an authorizer consumed: %d", code)
	}
	f.s.authenticator.RegisterAPIToken("viewer-token-0123456789", auth.RoleViewer)
	if code, _ := f.consume(out.AuthorizationID, cbody("run-1", attempt1), "viewer-token-0123456789"); code != 403 {
		t.Fatalf("a viewer consumed: %d", code)
	}
	// a runner cannot evaluate, revoke or promote either
	if rr := do(f.s, "POST", "/api/v1/revocations", runnerTok, map[string]any{"digest": digestA}); rr.Code != 403 {
		t.Fatalf("runner revoked: %d", rr.Code)
	}
	if rr := do(f.s, "POST", "/api/v1/evaluate", runnerTok, evalBody(f.priv, digestA)); rr.Code != 403 {
		t.Fatalf("runner evaluated: %d", rr.Code)
	}
}

func TestConsumeLifecycleOverHTTP(t *testing.T) {
	f := newAuthFixture(t)
	out, _ := f.issueOK(t, "run-1")

	code, m := f.consume(out.AuthorizationID, cbody("run-1", attempt1), runnerTok)
	if code != 200 || m["replay"] != false || m["use_number"] != float64(1) {
		t.Fatalf("first consume: %d %v", code, m)
	}
	var env attestation.DSSEEnvelope
	b, _ := json.Marshal(m["signed_consumption"])
	_ = json.Unmarshal(b, &env)
	var cp contract.ConsumptionPayload
	if err := contract.VerifyEnvelope(env, contract.ConsumptionPayloadType, f.signer.PublicKey(), &cp); err != nil || cp.AttemptID != attempt1 || cp.RunID != "run-1" || cp.ArtifactDigest != digestA {
		t.Fatalf("consumption proof: %v %+v", err, cp)
	}
	// idempotent retry of the same attempt
	if code, m := f.consume(out.AuthorizationID, cbody("run-1", attempt1), runnerTok); code != 200 || m["replay"] != true {
		t.Fatalf("retry: %d %v", code, m)
	}
	// another attempt of the same run: spent
	if code, m := f.consume(out.AuthorizationID, cbody("run-1", attempt2), runnerTok); code != 409 {
		t.Fatalf("second attempt: %d %v", code, m)
	}
	// another run id
	if code, _ := f.consume(out.AuthorizationID, cbody("run-2", attempt2), runnerTok); code != 409 {
		t.Fatalf("other run: %d", code)
	}
	// wrong artifact / environment
	b1 := cbody("run-1", attempt1)
	b1["artifact_digest"] = "sha256:" + strings.Repeat("e", 64)
	if code, _ := f.consume(out.AuthorizationID, b1, runnerTok); code != 409 {
		t.Fatalf("other digest: %d", code)
	}
	if code, _ := f.consume("auth-unknown", cbody("run-1", attempt1), runnerTok); code != 404 {
		t.Fatalf("unknown authorization: %d", code)
	}
	if code, _ := f.consume(out.AuthorizationID, map[string]any{"run_id": "run-1", "attempt_id": "short", "artifact_digest": digestA, "environment": "prod"}, runnerTok); code != 400 {
		t.Fatalf("guessable attempt id: %d", code)
	}
	// post-run receipt
	rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/complete", runnerTok, map[string]any{"attempt_id": attempt1, "result": "SUCCESS", "receipt_digest": "sha256:abc"})
	if rr.Code != 200 {
		t.Fatalf("complete: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/complete", runnerTok, map[string]any{"attempt_id": attempt1, "result": "SUCCESS"}); rr.Code != 409 {
		t.Fatalf("second complete: %d", rr.Code)
	}
}

func TestIssueIsIdempotentPerRunAndRefusesADifferentOne(t *testing.T) {
	f := newAuthFixture(t)
	out, _ := f.issueOK(t, "run-1")
	resp, again, _ := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-1", "commands": []string{"git"}})
	if resp.StatusCode != 200 || again.AuthorizationID != out.AuthorizationID || string(again.Envelope) != string(out.Envelope) {
		t.Fatalf("repeat: %d %+v", resp.StatusCode, again)
	}
	if resp, _, _ := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-1", "commands": []string{"git", "go"}}); resp.StatusCode != 409 {
		t.Fatalf("a different authorization for the same run: %d", resp.StatusCode)
	}
}

func TestRevocationAfterIssueBlocksConsume(t *testing.T) {
	f := newAuthFixture(t)
	out, _ := f.issueOK(t, "run-1")
	do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": digestA, "environment": "prod"})
	if code, _ := f.consume(out.AuthorizationID, cbody("run-1", attempt1), runnerTok); code != 403 {
		t.Fatalf("consume after revocation: %d", code)
	}
}

func TestExpiredAuthorizationCannotBeConsumed(t *testing.T) {
	f := newAuthFixture(t)
	out, _ := f.issueOK(t, "run-1")
	f.s.evaluator.Now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	if code, _ := f.consume(out.AuthorizationID, cbody("run-1", attempt1), runnerTok); code != 410 {
		t.Fatalf("expired: %d", code)
	}
}

func TestNoDecisionKeyMeansNoAuthorizationsAndNoStatus(t *testing.T) {
	f := newAuthFixture(t)
	f.s.evaluator.Signer = nil
	if resp, _, _ := f.issue(t, authzTok, map[string]any{"decision_id": f.dec.DecisionID, "run_id": "run-1", "commands": []string{"git"}}); resp.StatusCode != 503 {
		t.Fatalf("issue without key: %d", resp.StatusCode)
	}
	if rr := do(f.s, "GET", "/api/v1/decisions/"+f.dec.DecisionID+"/status?nonce=0123456789abcdef", runnerTok, nil); rr.Code != 503 {
		t.Fatalf("status without key: %d", rr.Code)
	}
}

// The status answer is signed, bound to the decision, the verifier's nonce and the time.
func TestStatusAnswerIsSignedAndBound(t *testing.T) {
	f := newAuthFixture(t)
	nonce := "nonce-0123456789abcdef"
	get := func(id, n string, tok string) (int, contract.StatusPayload, error) {
		rr := do(f.s, "GET", "/api/v1/decisions/"+id+"/status?nonce="+n, tok, nil)
		var m struct {
			Signed attestation.DSSEEnvelope `json:"signed_status"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		var p contract.StatusPayload
		err := contract.VerifyEnvelope(m.Signed, contract.StatusPayloadType, f.signer.PublicKey(), &p)
		return rr.Code, p, err
	}
	code, p, err := get(f.dec.DecisionID, nonce, runnerTok)
	if err != nil || code != 200 || !p.Valid || p.Status != "valid" || p.Nonce != nonce || p.DecisionID != f.dec.DecisionID || p.ArtifactDigest != digestA {
		t.Fatalf("status: %d %v %+v", code, err, p)
	}
	iss, _ := time.Parse(time.RFC3339, p.IssuedAt)
	exp, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	if exp.Sub(iss) != contract.StatusFreshness {
		t.Fatalf("freshness window = %s", exp.Sub(iss))
	}
	if code, _, _ := get(f.dec.DecisionID, "short", runnerTok); code != 400 {
		t.Fatalf("missing nonce accepted: %d", code)
	}
	if code, _, _ := get(f.dec.DecisionID, nonce, ""); code != 401 {
		t.Fatalf("unauthenticated status: %d", code)
	}
	f.s.authenticator.RegisterAPIToken("viewer-token-0123456789", auth.RoleViewer)
	if code, _, _ := get(f.dec.DecisionID, nonce, "viewer-token-0123456789"); code != 403 {
		t.Fatalf("a viewer read the status: %d", code)
	}
	do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": digestA, "environment": "prod"})
	if _, p, err := get(f.dec.DecisionID, nonce, runnerTok); err != nil || p.Valid || p.Status != "revoked" {
		t.Fatalf("revoked: %v %+v", err, p)
	}
	if code, p, err := get("nope", nonce, runnerTok); code != 404 || err != nil || p.Valid || p.Status != "unknown" {
		t.Fatalf("unknown: %d %v %+v", code, err, p)
	}
}

// Separate runner and authorizer tokens must be distinct from the admin token (a configuration the CLI refuses; the roles themselves are checked above).
func TestAuthorizationPayloadIsStrict(t *testing.T) {
	f := newAuthFixture(t)
	_, p := f.issueOK(t, "run-1")
	if p.SchemaVersion != contract.AuthorizationSchemaVersion || len(p.Commands) != 1 || p.Commands[0] != "git" || p.RuntimePolicy.AllowedCommands[0] != "git" {
		t.Fatalf("%+v", p)
	}
	if p.RuntimePolicy.ArtifactDigest != digestA || p.PolicyDigest != f.dec.PolicyDigest || p.Tenant != "" {
		t.Fatalf("%+v", p)
	}
}

// Continuous trust (E07): a policy change supersedes every decision made under the previous revision. The signed status says policy-superseded,
// consume refuses the outstanding authorization, and the monitor role (security-reviewer, skwatch) may read the signed status but not consume.
func TestAPolicyChangeSupersedesDecisionsAtStatusAndConsume(t *testing.T) {
	f := newAuthFixture(t)
	out, _ := f.issueOK(t, "run-ps")
	nonce := "nonce-0123456789abcdef"
	status := func(tok string) (int, contract.StatusPayload) {
		rr := do(f.s, "GET", "/api/v1/decisions/"+f.dec.DecisionID+"/status?nonce="+nonce, tok, nil)
		var m struct {
			Signed attestation.DSSEEnvelope `json:"signed_status"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		var p contract.StatusPayload
		if rr.Code == 200 {
			if err := contract.VerifyEnvelope(m.Signed, contract.StatusPayloadType, f.signer.PublicKey(), &p); err != nil {
				t.Fatalf("status signature: %v", err)
			}
		}
		return rr.Code, p
	}
	f.s.authenticator.RegisterAPIToken("reviewer-token-0123456789", auth.RoleSecurityReviewer)
	if code, p := status("reviewer-token-0123456789"); code != 200 || !p.Valid || p.Status != "valid" {
		t.Fatalf("the monitor role reads a valid status: %d %+v", code, p)
	}
	if code, _ := f.consume(out.AuthorizationID, cbody("run-ps", attempt1), "reviewer-token-0123456789"); code != 403 {
		t.Fatalf("the monitor role consumed an authorization: %d", code)
	}
	f.s.evaluator.Policy.Runtime.TimeoutSeconds++ // the policy revision changes after admission and issuance
	for _, tok := range []string{runnerTok, "reviewer-token-0123456789"} {
		if code, p := status(tok); code != 200 || p.Valid || p.Status != StatusPolicySuperseded {
			t.Fatalf("after the policy change: %d %+v", code, p)
		}
	}
	if code, m := f.consume(out.AuthorizationID, cbody("run-ps", attempt1), runnerTok); code != 409 || m["error"].(map[string]any)["code"] != "SKGATE-POLICY-CHANGED" {
		t.Fatalf("consume under a superseded policy: %d %v", code, m)
	}
	// back to the admitted revision: valid again (the digest, not a flag, decides)
	f.s.evaluator.Policy.Runtime.TimeoutSeconds--
	if code, p := status(runnerTok); code != 200 || !p.Valid {
		t.Fatalf("restored policy: %d %+v", code, p)
	}
	if code, m := f.consume(out.AuthorizationID, cbody("run-ps", attempt1), runnerTok); code != 200 {
		t.Fatalf("consume under the admitted policy: %d %v", code, m)
	}
}
