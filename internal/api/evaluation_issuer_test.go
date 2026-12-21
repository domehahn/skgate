package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
	"github.com/domehahn/skgate/internal/testutil"
)

const (
	evalIssuerTok = "eval-issuer-token-0123456789"
	evalTree      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	evalPkg       = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	evalSpec      = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	evalSuite     = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	evalRunnerKey = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	assuranceEnv  = "assurance-eval"
)

type evalFixture struct {
	s       *Server
	signer  *contract.Signer // decision key
	evalKey *contract.Signer // evaluation-authorizer key
	st      store.Store
}

func newSigner(t *testing.T) *contract.Signer {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	f := filepath.Join(t.TempDir(), "k")
	if err := fsutil.WritePrivateFile(f, []byte(hex.EncodeToString(sk))); err != nil {
		t.Fatal(err)
	}
	sg, err := contract.LoadSigner(f, "")
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

func newEvalFixture(t *testing.T, mutate func(*policy.Policy)) evalFixture {
	t.Helper()
	_, key := testutil.Key(t, "ev-1")
	p := policy.Policy{
		SchemaVersion: "1.0.0", Name: "p", Environments: []string{"production"},
		Assurance:  policy.AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0", RequireComplete: true},
		Signatures: policy.SignaturePolicy{TrustedKeys: []attestation.TrustedKey{key}},
		Risk:       policy.RiskPolicy{Maximum: "low"},
		Runtime:    policy.RuntimePolicy{AllowedCommands: []string{"git"}, TimeoutSeconds: 1, MaxOutputBytes: 1},
		Evaluation: &policy.EvaluationPolicy{Executables: []policy.EvaluationExecutable{{Name: "sh", SHA256: "sha256:" + strings.Repeat("e", 64)}}, Environment: assuranceEnv, PinnedSpecs: []policy.PinnedSpec{{SpecDigest: evalSpec, SuiteDigest: evalSuite}},
			RunnerKeys: []string{evalRunnerKey}, TTLSeconds: 300,
			Limits: policy.EvaluationLimits{TimeoutSeconds: 60, MaxMemoryMB: 512, MaxPIDs: 128, MaxOutputBytes: 1 << 20, MaxCPUSeconds: 60, MaxExecutions: 16}},
	}
	if mutate != nil {
		mutate(&p)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	dec, evk := newSigner(t), newSigner(t)
	st, _ := store.NewFileStore(t.TempDir())
	s := New(admission.New(p).WithSigner(dec), st, adminTok, true, slog.New(slog.NewTextHandler(os.Stderr, nil))).WithEvaluationSigner(evk)
	s.authenticator.RegisterAPIToken(runnerTok, auth.RoleRunner)
	s.authenticator.RegisterAPIToken(authzTok, auth.RoleAuthorizer)
	s.authenticator.RegisterAPIToken(evalIssuerTok, auth.RoleEvaluationIssuer)
	return evalFixture{s, dec, evk, st}
}

func evalReq() map[string]any {
	return map[string]any{"run_id": "eval-run-1", "task_id": "task-1", "artifact_digest": evalTree, "package_digest": evalPkg, "spec_digest": evalSpec, "suite_digest": evalSuite,
		"runner_key_id": evalRunnerKey, "artifact_author": "jwt:alice", "spec_author": "jwt:bob", "workspace_write": false}
}

func (f evalFixture) issue(tok string, body map[string]any) (int, evaluationResponse, map[string]any) {
	rr := do(f.s, "POST", "/api/v1/evaluation-authorizations", tok, body)
	var out evaluationResponse
	var raw map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	_ = json.Unmarshal(rr.Body.Bytes(), &raw)
	return rr.Code, out, raw
}

// open verifies an authorization the way skeval does: payload type, Ed25519 over the PAE by the evaluation-authorizer key, strict payload.
func (f evalFixture) open(t *testing.T, raw json.RawMessage) evalPayload {
	t.Helper()
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var p evalPayload
	if err := contract.VerifyEnvelope(env, EvaluationAuthorizationPayloadType, f.evalKey.PublicKey(), &p); err != nil {
		t.Fatalf("authorization does not verify: %v", err)
	}
	return p
}

// The pair is exactly what skeval and skrun consume: twin payloads of audience skeval-runner and skrun-evaluation, assurance environment, grants all false.
func TestEvaluationAuthorizationPair(t *testing.T) {
	f := newEvalFixture(t, nil)
	code, out, raw := f.issue(evalIssuerTok, evalReq())
	if code != 200 {
		t.Fatalf("issue: %d %v", code, raw)
	}
	r, s := f.open(t, out.RunnerAuthorization), f.open(t, out.SkrunAuthorization)
	if r.Audience != "skeval-runner" || s.Audience != "skrun-evaluation" || r.AuthorizationID == s.AuthorizationID || r.AuthorizationID != out.AuthorizationID {
		t.Fatalf("audiences / ids: %+v %+v", r, s)
	}
	for _, p := range []evalPayload{r, s} {
		if p.SchemaVersion != EvaluationAuthorizationSchema || p.Purpose != "evaluation" || p.Environment != assuranceEnv || !strings.HasPrefix(p.Environment, "assurance-") {
			t.Fatalf("payload: %+v", p)
		}
		if p.Grants != (evalGrants{}) || p.Capabilities.Network != "none" || len(p.Capabilities.Secrets) != 0 || p.Capabilities.ProductionData || p.Capabilities.HostCredentials || p.Capabilities.DockerSocket || p.Capabilities.WorkspaceWrite {
			t.Fatalf("capabilities: %+v", p)
		}
		if p.ArtifactDigest != evalTree || p.PackageDigest != evalPkg || p.SpecDigest != evalSpec || p.SuiteDigest != evalSuite || p.RunnerKeyID != evalRunnerKey || p.RunID != "eval-run-1" || p.TaskID != "task-1" {
			t.Fatalf("bindings: %+v", p)
		}
		if p.Capabilities.Limits != (evalLimits{TimeoutSeconds: 60, MaxMemoryMB: 512, MaxPIDs: 128, MaxOutputBytes: 1 << 20, MaxCPUSeconds: 60, MaxExecutions: 16}) {
			t.Fatalf("limits: %+v", p.Capabilities.Limits)
		}
		exp, _ := time.Parse(time.RFC3339, p.ExpiresAt)
		iss, _ := time.Parse(time.RFC3339, p.IssuedAt)
		if exp.Sub(iss) != 300*time.Second || p.KeyID != f.evalKey.KeyID() {
			t.Fatalf("validity / key: %+v", p)
		}
	}
	s.AuthorizationID, s.Audience = r.AuthorizationID, r.Audience
	if a, b := evalJSON(r), evalJSON(s); !bytes.Equal(a, b) {
		t.Fatalf("the twins differ beyond audience and id:\n%s\n%s", a, b)
	}
	// signed by the evaluation-authorizer key, which is NOT the decision key: neither verifies as the other
	var env attestation.DSSEEnvelope
	_ = json.Unmarshal(out.RunnerAuthorization, &env)
	var p evalPayload
	if err := contract.VerifyEnvelope(env, EvaluationAuthorizationPayloadType, f.signer.PublicKey(), &p); err == nil {
		t.Fatal("an Evaluation Authorization verified under the decision key")
	}
	var ap contract.AuthorizationPayload
	if err := contract.VerifyEnvelope(env, contract.AuthorizationPayloadType, f.evalKey.PublicKey(), &ap); err == nil {
		t.Fatal("an Evaluation Authorization verified as an execution authorization")
	}
	// no decision is created, and the execution-authorization routes know nothing about it
	if ds, _ := f.st.GetDecisions(); len(ds) != 0 {
		t.Fatalf("%d decisions stored", len(ds))
	}
	rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/consume", runnerTok,
		map[string]any{"run_id": "eval-run-1", "attempt_id": "attempt-0000000000000001", "artifact_digest": evalPkg, "environment": assuranceEnv})
	if rr.Code == 200 {
		t.Fatalf("an evaluation authorization was consumable as an execution authorization: %d %s", rr.Code, rr.Body.String())
	}
}

func evalJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestEvaluationIssuanceRoles(t *testing.T) {
	f := newEvalFixture(t, nil)
	f.s.authenticator.RegisterAPIToken("evaluator-token-0123456789", auth.RoleEvaluator)
	for name, c := range map[string]struct {
		tok  string
		want int
	}{"anonymous": {"", 401}, "wrong token": {"nope", 401}, "authorizer": {authzTok, 403}, "runner": {runnerTok, 403}, "evaluator": {"evaluator-token-0123456789", 403}} {
		if code, _, raw := f.issue(c.tok, evalReq()); code != c.want {
			t.Errorf("%s: got %d want %d (%v)", name, code, c.want, raw)
		}
	}
	if code, _, raw := f.issue(evalIssuerTok, evalReq()); code != 200 {
		t.Fatalf("evaluation-issuer: %d %v", code, raw)
	}
	for _, ep := range []string{"/api/v1/execution-authorizations", "/api/v1/evaluate", "/api/v1/revocations"} {
		if rr := do(f.s, "POST", ep, evalIssuerTok, map[string]any{}); rr.Code != 403 {
			t.Errorf("the evaluation issuer reached %s: %d", ep, rr.Code)
		}
	}
}

func TestEvaluationIssuanceRefusals(t *testing.T) {
	f := newEvalFixture(t, nil)
	mut := func(k string, v any) map[string]any { m := evalReq(); m[k] = v; return m }
	for name, c := range map[string]struct {
		body map[string]any
		want int
		code string
	}{
		"spec not pinned":                    {mut("spec_digest", "sha256:"+strings.Repeat("a", 64)), 403, "SKGATE-EVALUATION-SPEC-NOT-PINNED"},
		"suite not pinned":                   {mut("suite_digest", "sha256:"+strings.Repeat("a", 64)), 403, "SKGATE-EVALUATION-SPEC-NOT-PINNED"},
		"runner key not listed":              {mut("runner_key_id", "sha256:"+strings.Repeat("a", 64)), 403, "SKGATE-EVALUATION-RUNNER-NOT-ALLOWED"},
		"artifact author equals spec author": {mut("spec_author", "jwt:alice"), 403, "SKGATE-EVALUATION-SEPARATION"},
		"workspace write":                    {mut("workspace_write", true), 403, "SKGATE-EVALUATION-WORKSPACE-WRITE"},
		"no artifact author":                 {mut("artifact_author", ""), 400, "SKGATE-EVALUATION-INVALID"},
		"no spec author":                     {mut("spec_author", ""), 400, "SKGATE-EVALUATION-INVALID"},
		"no task id":                         {mut("task_id", ""), 400, "SKGATE-EVALUATION-INVALID"},
		"bad tree digest":                    {mut("artifact_digest", "sha256:abc"), 400, "SKGATE-EVALUATION-INVALID"},
		"bad package digest":                 {mut("package_digest", "md5:x"), 400, "SKGATE-EVALUATION-INVALID"},
		"bad run id":                         {mut("run_id", "../x y"), 400, "SKGATE-EVALUATION-INVALID"},
		"unknown member (network)":           {mut("network", "any"), 400, "SKGATE-EVALUATION-INVALID"},
		"unknown member (limits)":            {mut("max_executions", 9999), 400, "SKGATE-EVALUATION-INVALID"},
		"unknown member (grants)":            {mut("grants", map[string]bool{"admission": true}), 400, "SKGATE-EVALUATION-INVALID"},
	} {
		code, _, raw := f.issue(evalIssuerTok, c.body)
		got, _ := raw["error"].(map[string]any)
		if code != c.want || got == nil || got["code"] != c.code {
			t.Errorf("%s: got %d %v, want %d %s", name, code, raw, c.want, c.code)
		}
	}
}

// The requester must not be one of the authors: the identity comes from the authenticated principal, never from the body.
func TestRequesterMustNotBeAnAuthor(t *testing.T) {
	f := newEvalFixture(t, nil)
	me := auth.TokenSubject(evalIssuerTok)
	for name, body := range map[string]map[string]any{
		"requester is the artifact author": func() map[string]any { m := evalReq(); m["artifact_author"] = me; return m }(),
		"requester is the spec author":     func() map[string]any { m := evalReq(); m["spec_author"] = me; return m }(),
	} {
		code, _, raw := f.issue(evalIssuerTok, body)
		if e, _ := raw["error"].(map[string]any); code != 403 || e["code"] != "SKGATE-EVALUATION-SEPARATION" {
			t.Errorf("%s: %d %v", name, code, raw)
		}
	}
}

func TestEvaluationEndpointIsOffWithoutAssuranceModeOrKey(t *testing.T) {
	f := newEvalFixture(t, func(p *policy.Policy) { p.Evaluation = nil })
	if code, _, _ := f.issue(evalIssuerTok, evalReq()); code != 404 {
		t.Fatalf("got %d, want 404 when policy.evaluation is not configured", code)
	}
	f = newEvalFixture(t, nil)
	f.s.evalSigner = nil
	if code, _, _ := f.issue(evalIssuerTok, evalReq()); code != 503 {
		t.Fatalf("got %d, want 503 without an evaluation-authorizer key", code)
	}
}

func TestEvaluationIssuanceIsIdempotentPerRun(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, first, _ := f.issue(evalIssuerTok, evalReq())
	code, again, _ := f.issue(evalIssuerTok, evalReq())
	if code != 200 || again.AuthorizationID != first.AuthorizationID || !again.Existing || first.Existing || !bytes.Equal(again.SkrunAuthorization, first.SkrunAuthorization) {
		t.Fatalf("repeat: %d %+v", code, again)
	}
	for name, body := range map[string]map[string]any{
		"other tree":   func() map[string]any { m := evalReq(); m["artifact_digest"] = evalPkg; return m }(),
		"other task":   func() map[string]any { m := evalReq(); m["task_id"] = "task-2"; return m }(),
		"other author": func() map[string]any { m := evalReq(); m["artifact_author"] = "jwt:carol"; return m }(),
	} {
		if code, _, raw := f.issue(evalIssuerTok, body); code != 409 {
			t.Errorf("%s: got %d want 409 (%v)", name, code, raw)
		}
	}
}

func TestRevokedArtifactGetsNoEvaluationAuthorization(t *testing.T) {
	f := newEvalFixture(t, nil)
	if rr := do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": evalPkg}); rr.Code != 201 {
		t.Fatalf("revoke: %d", rr.Code)
	}
	if code, _, raw := f.issue(evalIssuerTok, evalReq()); code != 403 {
		t.Fatalf("issuing for a revoked artifact: %d %v", code, raw)
	}
}

// assurance-* is never an admission environment: evaluating for it is DENY.
func TestEvaluationNeverMintsDecisionsOrEvidence(t *testing.T) {
	f := newEvalFixture(t, nil)
	f.issue(evalIssuerTok, evalReq())
	req := admission.EvaluationRequest{Subject: admission.ArtifactSubject{Name: "s", Version: "1.0.0", Digest: evalPkg}, Environment: assuranceEnv, Evidence: admission.Evidence{SubjectDigest: evalPkg}}
	rr := do(f.s, "POST", "/api/v1/evaluate", adminTok, req)
	var d admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &d)
	if d.Decision != admission.Deny || d.SignedDecision != nil {
		t.Fatalf("evaluate for an assurance environment: %s signed=%v", d.Decision, d.SignedDecision != nil)
	}
	found := false
	for _, r := range d.Reasons {
		found = found || r.Code == "SKGATE-ENVIRONMENT-DENIED"
	}
	if !found {
		t.Fatalf("reasons: %+v", d.Reasons)
	}
}
