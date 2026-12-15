package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
	"github.com/domehahn/skgate/internal/testutil"
)

const (
	evalIssuerTok = "eval-issuer-token-0123456789"
	evalTree      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	evalPkg       = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	shPath        = "/usr/bin/dash"
	shSum         = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	assuranceEnv  = "assurance-eval"
)

type evalFixture struct {
	s      *Server
	signer *contract.Signer
	st     store.Store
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
		Evaluation: &policy.EvaluationPolicy{Environment: assuranceEnv, Executables: map[string]policy.ExecutablePin{"dash": {Path: shPath, SHA256: shSum}},
			MaxTimeoutSeconds: 120, MaxOutputBytes: 1 << 20, TTLSeconds: 300},
	}
	if mutate != nil {
		mutate(&p)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	keyFile := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(sk)), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := contract.LoadSigner(keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.NewFileStore(t.TempDir())
	s := New(admission.New(p).WithSigner(signer), st, adminTok, true, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	s.authenticator.RegisterAPIToken(runnerTok, auth.RoleRunner)
	s.authenticator.RegisterAPIToken(authzTok, auth.RoleAuthorizer)
	s.authenticator.RegisterAPIToken(evalIssuerTok, auth.RoleEvaluationIssuer)
	return evalFixture{s, signer, st}
}

func evalReq() map[string]any {
	return map[string]any{"RunID": "eval-run-1", "TaskID": "task-1", "ArtifactDigest": evalTree, "PackageDigest": evalPkg, "Command": shPath,
		"WorkspaceWrite": false, "TimeoutSeconds": 60, "MaxOutputBytes": 4096}
}

func (f evalFixture) issue(tok string, body map[string]any) (int, authorizationResponse, map[string]any) {
	rr := do(f.s, "POST", "/api/v1/evaluation-authorizations", tok, body)
	var out authorizationResponse
	var raw map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	_ = json.Unmarshal(rr.Body.Bytes(), &raw)
	return rr.Code, out, raw
}

func (f evalFixture) payload(t *testing.T, out authorizationResponse) contract.AuthorizationPayload {
	t.Helper()
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(out.Envelope, &env); err != nil {
		t.Fatal(err)
	}
	var p contract.AuthorizationPayload
	if err := contract.VerifyEnvelope(env, contract.AuthorizationPayloadType, f.signer.PublicKey(), &p); err != nil {
		t.Fatalf("authorization does not verify: %v", err)
	}
	return p
}

// The issued object is exactly what the contract promises: assurance environment, one use, pinned command, no network, no secrets, bound digests.
func TestEvaluationAuthorizationShape(t *testing.T) {
	f := newEvalFixture(t, nil)
	code, out, raw := f.issue(evalIssuerTok, evalReq())
	if code != 200 {
		t.Fatalf("issue: %d %v", code, raw)
	}
	p := f.payload(t, out)
	if p.Environment != assuranceEnv || !strings.HasPrefix(p.Environment, "assurance-") || p.MaxUses != 1 || p.Audience != "skrun" {
		t.Fatalf("payload: %+v", p)
	}
	if p.ArtifactDigest != evalTree || p.PackageDigest != evalPkg || p.RunID != "eval-run-1" || p.TaskID != "task-1" || p.RuntimePolicy.ArtifactDigest != evalTree {
		t.Fatalf("binding: %+v", p)
	}
	if len(p.Commands) != 1 || p.Commands[0] != "dash" {
		t.Fatalf("commands: %v", p.Commands)
	}
	if len(p.Executables) != 1 || p.Executables[0].Path != shPath || p.Executables[0].SHA256 != shSum {
		t.Fatalf("executables not pinned: %+v", p.Executables)
	}
	rp := p.RuntimePolicy
	if rp.AllowNetwork || rp.AllowWorkspaceWrite || len(rp.AllowedSecrets) != 0 || rp.TimeoutSeconds != 60 || rp.MaxOutputBytes != 4096 {
		t.Fatalf("runtime policy: %+v", rp)
	}
	exp, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	iss, _ := time.Parse(time.RFC3339, p.IssuedAt)
	if exp.Sub(iss) != 300*time.Second {
		t.Fatalf("ttl = %s", exp.Sub(iss))
	}
	// Not an admission decision: no decision exists for it, and it does not verify as one.
	if ds, _ := f.st.GetDecisions(); len(ds) != 0 {
		t.Fatalf("issuing an evaluation authorization stored %d decisions", len(ds))
	}
	var env attestation.DSSEEnvelope
	_ = json.Unmarshal(out.Envelope, &env)
	if _, err := contract.Verify(env, f.signer.PublicKey(), time.Now()); err == nil {
		t.Fatal("an evaluation authorization verified as an admission decision")
	}
}

// pinned command is `sh`-class: the basename is what skrun's allowed_commands names.
func TestEvaluationCommandIsThePinnedBasename(t *testing.T) {
	f := newEvalFixture(t, func(p *policy.Policy) {
		p.Evaluation.Executables = map[string]policy.ExecutablePin{"sh": {Path: "/bin/sh", SHA256: shSum}}
	})
	req := evalReq()
	req["Command"] = "/bin/sh"
	code, out, raw := f.issue(evalIssuerTok, req)
	if code != 200 {
		t.Fatalf("issue: %d %v", code, raw)
	}
	if p := f.payload(t, out); len(p.Commands) != 1 || p.Commands[0] != "sh" || p.Executables[0].Path != "/bin/sh" {
		t.Fatalf("payload: %+v", p)
	}
	req = evalReq()
	req["RunID"] = "eval-run-2"
	req["Command"] = "sh"
	if code, _, raw := f.issue(evalIssuerTok, req); code != 200 {
		t.Fatalf("basename command: %d %v", code, raw)
	}
}

// Only the evaluation-issuer role (and the admin) can issue; the production authorizer, runner, evaluator and anonymous callers cannot.
func TestEvaluationIssuanceRoles(t *testing.T) {
	f := newEvalFixture(t, nil)
	f.s.authenticator.RegisterAPIToken("evaluator-token-0123456789", auth.RoleEvaluator)
	f.s.authenticator.RegisterAPIToken("viewer-token-0123456789", auth.RoleViewer)
	for name, c := range map[string]struct {
		tok  string
		want int
	}{
		"anonymous": {"", 401}, "wrong token": {"nope", 401}, "authorizer": {authzTok, 403}, "runner": {runnerTok, 403},
		"evaluator": {"evaluator-token-0123456789", 403}, "viewer": {"viewer-token-0123456789", 403},
	} {
		if code, _, raw := f.issue(c.tok, evalReq()); code != c.want {
			t.Errorf("%s: got %d want %d (%v)", name, code, c.want, raw)
		}
	}
	if code, _, raw := f.issue(evalIssuerTok, evalReq()); code != 200 {
		t.Fatalf("evaluation-issuer: %d %v", code, raw)
	}
	// the evaluation issuer cannot do anything else
	if rr := do(f.s, "POST", "/api/v1/execution-authorizations", evalIssuerTok, map[string]any{"decision_id": "x", "run_id": "r", "commands": []string{"sh"}}); rr.Code != 403 {
		t.Errorf("evaluation issuer issued a production authorization: %d", rr.Code)
	}
	if rr := do(f.s, "POST", "/api/v1/evaluate", evalIssuerTok, map[string]any{}); rr.Code != 403 {
		t.Errorf("evaluation issuer evaluated: %d", rr.Code)
	}
	if rr := do(f.s, "POST", "/api/v1/revocations", evalIssuerTok, map[string]any{"digest": evalTree}); rr.Code != 403 {
		t.Errorf("evaluation issuer revoked: %d", rr.Code)
	}
}

func TestEvaluationIssuanceRefusals(t *testing.T) {
	f := newEvalFixture(t, nil)
	mut := func(k string, v any) map[string]any { m := evalReq(); m[k] = v; return m }
	for name, c := range map[string]struct {
		body map[string]any
		want int
	}{
		"command not pinned":       {mut("Command", "/bin/bash"), 403},
		"other basename":           {mut("Command", "python3"), 403},
		"other path same basename": {mut("Command", "/tmp/evil/dash"), 403},
		"empty command":            {mut("Command", ""), 403},
		"workspace write":          {mut("WorkspaceWrite", true), 403},
		"timeout too long":         {mut("TimeoutSeconds", 121), 400},
		"timeout zero":             {mut("TimeoutSeconds", 0), 400},
		"output too large":         {mut("MaxOutputBytes", 1<<20+1), 400},
		"bad tree digest":          {mut("ArtifactDigest", "sha256:abc"), 400},
		"missing tree digest":      {mut("ArtifactDigest", ""), 400},
		"bad package digest":       {mut("PackageDigest", "md5:x"), 400},
		"bad run id":               {mut("RunID", "../x y"), 400},
		"unknown field":            {mut("environment", "production"), 400},
		"unknown field (network)":  {mut("AllowNetwork", true), 400},
		"unknown field (secrets)":  {mut("AllowedSecrets", []string{"TOKEN"}), 400},
	} {
		if code, _, raw := f.issue(evalIssuerTok, c.body); code != c.want {
			t.Errorf("%s: got %d want %d (%v)", name, code, c.want, raw)
		}
	}
}

func TestEvaluationEndpointsAreOffWithoutAssuranceMode(t *testing.T) {
	f := newEvalFixture(t, func(p *policy.Policy) { p.Evaluation = nil })
	if code, _, _ := f.issue(evalIssuerTok, evalReq()); code != 404 {
		t.Fatalf("got %d, want 404 when policy.evaluation is not configured", code)
	}
}

// One authorization per run: the identical request is idempotent (lost response), a different one for the same run is refused.
func TestEvaluationIssuanceIsIdempotentPerRun(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, first, _ := f.issue(evalIssuerTok, evalReq())
	code, again, _ := f.issue(evalIssuerTok, evalReq())
	if code != 200 || again.AuthorizationID != first.AuthorizationID || !again.Existing || first.Existing {
		t.Fatalf("repeat: %d %+v", code, again)
	}
	for name, body := range map[string]map[string]any{
		"other tree": func() map[string]any { m := evalReq(); m["ArtifactDigest"] = evalPkg; return m }(),
		"other task": func() map[string]any { m := evalReq(); m["TaskID"] = "task-2"; return m }(),
		"other time": func() map[string]any { m := evalReq(); m["TimeoutSeconds"] = 30; return m }(),
	} {
		if code, _, raw := f.issue(evalIssuerTok, body); code != 409 {
			t.Errorf("%s: got %d want 409 (%v)", name, code, raw)
		}
	}
}

func (f evalFixture) consume(id, run, attemptID string) (int, map[string]any) {
	rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+id+"/consume", runnerTok,
		map[string]any{"run_id": run, "attempt_id": attemptID, "artifact_digest": evalPkg, "environment": assuranceEnv})
	var m map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &m)
	return rr.Code, m
}

// Single use: the first attempt consumes, a second attempt is refused (replay), the same attempt is an idempotent retry; concurrent attempts: one wins.
func TestEvaluationAuthorizationIsSingleUse(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, out, _ := f.issue(evalIssuerTok, evalReq())
	if code, m := f.consume(out.AuthorizationID, "eval-run-1", attempt1); code != 200 || m["use_number"].(float64) != 1 {
		t.Fatalf("first consume: %d %v", code, m)
	}
	if code, m := f.consume(out.AuthorizationID, "eval-run-1", attempt2); code != 409 {
		t.Fatalf("replayed authorization (new attempt): %d %v", code, m)
	}
	if code, m := f.consume(out.AuthorizationID, "eval-run-1", attempt1); code != 200 || m["replay"] != true {
		t.Fatalf("retry of the same attempt: %d %v", code, m)
	}
	if code, _ := f.consume(out.AuthorizationID, "eval-run-OTHER", attempt1); code != 409 {
		t.Fatalf("other run: %d", code)
	}

	_, out2, _ := f.issue(evalIssuerTok, func() map[string]any { m := evalReq(); m["RunID"] = "eval-run-2"; return m }())
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a := "attempt-" + strings.Repeat("0", 8) + string(rune('a'+i)) + "0000000"
			if code, _ := f.consume(out2.AuthorizationID, "eval-run-2", a); code == 200 {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent attempts consumed a single-use authorization, want exactly 1", wins)
	}
}

func TestEvaluationConsumeBindsEnvironmentAndDigest(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, out, _ := f.issue(evalIssuerTok, evalReq())
	rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/consume", runnerTok,
		map[string]any{"run_id": "eval-run-1", "attempt_id": attempt1, "artifact_digest": evalPkg, "environment": "production"})
	if rr.Code != 409 {
		t.Fatalf("consume for another environment: %d", rr.Code)
	}
	rr = do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/consume", runnerTok,
		map[string]any{"run_id": "eval-run-1", "attempt_id": attempt1, "artifact_digest": evalTree, "environment": assuranceEnv})
	if rr.Code != 409 {
		t.Fatalf("consume with the tree digest instead of the admission (package) digest: %d", rr.Code)
	}
	if rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/consume", evalIssuerTok,
		map[string]any{"run_id": "eval-run-1", "attempt_id": attempt1, "artifact_digest": evalPkg, "environment": assuranceEnv}); rr.Code != 403 {
		t.Fatalf("the evaluation issuer consumed an authorization: %d", rr.Code)
	}
}

func (f evalFixture) status(t *testing.T, decisionID string) (int, contract.StatusPayload) {
	t.Helper()
	nonce := "nonce-0123456789abcdef"
	rr := do(f.s, "GET", "/api/v1/decisions/"+decisionID+"/status?nonce="+nonce, runnerTok, nil)
	var m struct {
		Signed attestation.DSSEEnvelope `json:"signed_status"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &m)
	var sp contract.StatusPayload
	if rr.Code == 200 || rr.Code == 404 {
		if err := contract.VerifyEnvelope(m.Signed, contract.StatusPayloadType, f.signer.PublicKey(), &sp); err != nil {
			t.Fatalf("status not verifiable: %v (%s)", err, rr.Body.String())
		}
		if sp.Nonce != nonce || sp.DecisionID != decisionID {
			t.Fatalf("status not bound to the question: %+v", sp)
		}
	}
	return rr.Code, sp
}

func TestEvaluationStatusFollowsRevocation(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, out, _ := f.issue(evalIssuerTok, evalReq())
	p := f.payload(t, out)
	if code, sp := f.status(t, p.DecisionID); code != 200 || !sp.Valid || sp.Status != "valid" || sp.ArtifactDigest != evalPkg || sp.Environment != assuranceEnv {
		t.Fatalf("status: %d %+v", code, sp)
	}
	if code, sp := f.status(t, "eval-doesnotexist"); code != 404 || sp.Valid || sp.Status != "unknown" {
		t.Fatalf("unknown: %d %+v", code, sp)
	}
	if rr := do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": evalPkg}); rr.Code != 201 {
		t.Fatalf("revoke: %d", rr.Code)
	}
	if code, sp := f.status(t, p.DecisionID); code != 200 || sp.Valid || sp.Status != "revoked" {
		t.Fatalf("after revocation: %d %+v", code, sp)
	}
	if code, m := f.consume(out.AuthorizationID, "eval-run-1", attempt1); code != 403 {
		t.Fatalf("consume after revocation: %d %v", code, m)
	}
	if code, _, _ := f.issue(evalIssuerTok, func() map[string]any { m := evalReq(); m["RunID"] = "eval-run-9"; return m }()); code != 403 {
		t.Fatalf("issuing for a revoked artifact: %d", code)
	}
}

func TestEvaluationCompleteRecordsTheReceiptOnce(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, out, _ := f.issue(evalIssuerTok, evalReq())
	f.consume(out.AuthorizationID, "eval-run-1", attempt1)
	body := map[string]any{"attempt_id": attempt1, "result": "success", "receipt_digest": "sha256:" + strings.Repeat("a", 64)}
	if rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/complete", runnerTok, body); rr.Code != 200 {
		t.Fatalf("complete: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(f.s, "POST", "/api/v1/execution-authorizations/"+out.AuthorizationID+"/complete", runnerTok, body); rr.Code == 200 {
		t.Fatal("complete recorded twice")
	}
}

// An evaluation authorization can never become an admission decision, and assurance-* is never an admission environment.
func TestEvaluationNeverMintsDecisionsOrEvidence(t *testing.T) {
	f := newEvalFixture(t, nil)
	_, out, _ := f.issue(evalIssuerTok, evalReq())
	p := f.payload(t, out)
	// a production authorization cannot be derived from it
	if rr := do(f.s, "POST", "/api/v1/execution-authorizations", authzTok, map[string]any{"decision_id": p.DecisionID, "run_id": "r2", "commands": []string{"sh"}}); rr.Code != 404 {
		t.Fatalf("an evaluation 'decision id' resolved to an admission decision: %d", rr.Code)
	}
	// evaluating for the assurance environment is DENY: it is not an admission environment
	req := admission.EvaluationRequest{Subject: admission.ArtifactSubject{Name: "s", Version: "1", Digest: evalPkg}, Environment: assuranceEnv, Evidence: admission.Evidence{SubjectDigest: evalPkg}}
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
	_ = http.StatusOK
}
