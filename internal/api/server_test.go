package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func newServer(t *testing.T, production bool) (*Server, ed25519.PrivateKey, *contract.Signer) {
	t.Helper()
	priv, key := testutil.Key(t, "ev-1")
	p := policy.Policy{
		SchemaVersion: "1.0.0",
		Name:          "p",
		Environments:  []string{"prod"},
		Assurance:     policy.AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0", RequireComplete: true},
		Signatures:    policy.SignaturePolicy{TrustedKeys: []attestation.TrustedKey{key}},
		// The production baseline (policy.ProductionBaselineViolations): a production server denies under a policy without it.
		Capabilities: policy.CapabilityPolicy{Deny: policy.ProductionDeniedCapabilities(), ApprovalRequired: policy.ProductionApprovalCapabilities()},
		Risk:         policy.RiskPolicy{Maximum: "low"},
		Runtime:      policy.RuntimePolicy{AllowedCommands: []string{"git", "go"}, TimeoutSeconds: 1, MaxOutputBytes: 1},
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	keyFile := filepath.Join(t.TempDir(), "k")
	if err := fsutil.WritePrivateFile(keyFile, []byte(hex.EncodeToString(sk))); err != nil {
		t.Fatal(err)
	}
	signer, err := contract.LoadSigner(keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.NewFileStore(t.TempDir())
	s := New(admission.New(p).WithSigner(signer), st, "admin-token-0123456789", production, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	return s, priv, signer
}

func do(s *Server, method, path, token string, body any) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	return rr
}

func evalBody(priv ed25519.PrivateKey, digest string) admission.EvaluationRequest {
	return admission.EvaluationRequest{
		Subject:     admission.ArtifactSubject{Name: "skill", Version: "1.0.0", Digest: digest},
		Environment: "prod",
		Evidence:    admission.Evidence{SubjectDigest: digest, SecurityEvidence: testutil.Sign(testutil.Clean(digest, time.Now()), priv, "ev-1")},
	}
}

// No Authorization header is a 401 in every mode: there is no anonymous or development admin.
func TestNoAuthorizationHeaderIs401InEveryMode(t *testing.T) {
	for _, prod := range []bool{true, false} {
		s, _, _ := newServer(t, prod)
		for _, ep := range []struct{ m, p string }{
			{"POST", "/api/v1/evaluate"}, {"POST", "/api/v1/revocations"}, {"POST", "/api/v1/promotions"}, {"POST", "/api/v1/quarantines"},
			{"DELETE", "/api/v1/quarantines?id=x"}, {"GET", "/api/v1/decisions"}, {"GET", "/api/v1/decisions/x/status"}, {"GET", "/api/v1/revocations"},
		} {
			if rr := do(s, ep.m, ep.p, "", nil); rr.Code != http.StatusUnauthorized {
				t.Errorf("production=%v %s %s: got %d, want 401", prod, ep.m, ep.p, rr.Code)
			}
		}
		if rr := do(s, "GET", "/api/v1/decisions", "wrong-token", nil); rr.Code != http.StatusUnauthorized {
			t.Errorf("wrong token: got %d", rr.Code)
		}
	}
}

func TestAuditIdentitiesComeOnlyFromTheAuthenticatedCaller(t *testing.T) {
	s, priv, _ := newServer(t, true)
	s.authenticator.RegisterAPIToken("promo-token-0123456789", auth.RolePromoter)
	s.authenticator.RegisterAPIToken("sec-token-0123456789", auth.RoleSecurityReviewer)

	rr := do(s, "POST", "/api/v1/evaluate", "admin-token-0123456789", evalBody(priv, digestA))
	var dec admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &dec)
	if dec.Decision != admission.Allow {
		t.Fatalf("got %s %v", dec.Decision, dec.Reasons)
	}
	if dec.RequestedBy != auth.TokenSubject("admin-token-0123456789") {
		t.Fatalf("requested_by = %q", dec.RequestedBy)
	}

	// A body that names the actor is refused outright (unknown field), for every audit identity.
	forged := map[string]map[string]any{
		"/api/v1/promotions":  {"decision_id": dec.DecisionID, "digest": digestA, "environment": "prod", "promoted_by": "alice"},
		"/api/v1/revocations": {"digest": digestA, "environment": "prod", "revoked_by": "alice"},
		"/api/v1/quarantines": {"digest": digestA, "environment": "prod", "quarantined_by": "alice"},
	}
	for path, body := range forged {
		if rr := do(s, "POST", path, "admin-token-0123456789", body); rr.Code != http.StatusBadRequest {
			t.Errorf("%s with an actor in the body: got %d, want 400", path, rr.Code)
		}
	}

	// Without the forged field the identity is the token holder's.
	if rr := do(s, "POST", "/api/v1/promotions", "promo-token-0123456789", map[string]any{"decision_id": dec.DecisionID, "digest": digestA, "environment": "prod"}); rr.Code != 201 {
		t.Fatalf("promotion: %d %s", rr.Code, rr.Body)
	}
	if rr := do(s, "POST", "/api/v1/revocations", "admin-token-0123456789", map[string]any{"digest": digestA, "environment": "prod"}); rr.Code != 201 {
		t.Fatalf("revocation: %d %s", rr.Code, rr.Body)
	}
	if rr := do(s, "POST", "/api/v1/quarantines", "sec-token-0123456789", map[string]any{"digest": digestA, "environment": "prod"}); rr.Code != 201 {
		t.Fatalf("quarantine: %d %s", rr.Code, rr.Body)
	}
	proms, _ := s.store.GetPromotions("")
	revs, _ := s.store.GetRevocations("")
	quars, _ := s.store.GetQuarantines("")
	if proms[0].PromotedBy != auth.TokenSubject("promo-token-0123456789") {
		t.Errorf("promoted_by = %q", proms[0].PromotedBy)
	}
	if revs[0].RevokedBy != auth.TokenSubject("admin-token-0123456789") {
		t.Errorf("revoked_by = %q", revs[0].RevokedBy)
	}
	if quars[0].QuarantinedBy != auth.TokenSubject("sec-token-0123456789") {
		t.Errorf("quarantined_by = %q", quars[0].QuarantinedBy)
	}
}

func TestRolesAreEnforced(t *testing.T) {
	s, _, _ := newServer(t, true)
	s.authenticator.RegisterAPIToken("promo-token-0123456789", auth.RolePromoter)
	if rr := do(s, "POST", "/api/v1/revocations", "promo-token-0123456789", map[string]any{"digest": digestA}); rr.Code != http.StatusForbidden {
		t.Fatalf("promoter revoking: %d", rr.Code)
	}
}

// The credential of a caller that only asks for decisions (role evaluator): it evaluates and reads the revocation state, and every route that
// changes what is admitted or issues or consumes an execution right refuses it. A revocation it attempted leaves no record.
func TestAnEvaluatorEvaluatesAndReadsButChangesNothing(t *testing.T) {
	s, priv, _ := newServer(t, true)
	const tok = "evaluator-token-0123456789"
	s.authenticator.RegisterAPIToken(tok, auth.RoleEvaluator)
	rr := do(s, "POST", "/api/v1/evaluate", tok, evalBody(priv, digestA))
	var dec admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &dec)
	if rr.Code != 200 || dec.Decision != admission.Allow || dec.SignedDecision == nil {
		t.Fatalf("evaluator evaluating: %d %s", rr.Code, rr.Body)
	}
	for _, path := range []string{"/api/v1/revocations", "/api/v1/promotions", "/api/v1/quarantines"} {
		if rr := do(s, "GET", path, tok, nil); rr.Code != 200 {
			t.Errorf("evaluator reading %s: %d", path, rr.Code)
		}
	}
	body := map[string]any{"digest": digestA, "environment": "prod", "decision_id": dec.DecisionID}
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/revocations"}, {"POST", "/api/v1/promotions"}, {"POST", "/api/v1/quarantines"}, {"DELETE", "/api/v1/quarantines"},
		{"POST", "/api/v1/execution-authorizations"}, {"POST", "/api/v1/execution-authorizations/x/consume"},
		{"POST", "/api/v1/execution-authorizations/x/complete"}, {"POST", "/api/v1/evaluation-authorizations"}, {"POST", "/api/v1/offline-bundles"},
		{"GET", "/api/v1/decisions"}, {"GET", "/api/v1/decisions/" + dec.DecisionID + "/status?nonce=0123456789abcdef"},
	} {
		var b any
		if c.method != "GET" {
			b = body
		}
		if rr := do(s, c.method, c.path, tok, b); rr.Code != http.StatusForbidden {
			t.Errorf("evaluator %s %s: got %d, want 403", c.method, c.path, rr.Code)
		}
	}
	revs, _ := s.store.GetRevocations("")
	proms, _ := s.store.GetPromotions("")
	quars, _ := s.store.GetQuarantines("")
	if len(revs)+len(proms)+len(quars) != 0 {
		t.Fatalf("a refused request left a record: %d revocations, %d promotions, %d quarantines", len(revs), len(proms), len(quars))
	}
	// the artifact is still admitted: nothing the evaluator sent changed the gate's state
	rr = do(s, "POST", "/api/v1/evaluate", tok, evalBody(priv, digestA))
	_ = json.Unmarshal(rr.Body.Bytes(), &dec)
	if dec.Decision != admission.Allow {
		t.Fatalf("after the refused attempts: %s %v", dec.Decision, dec.Reasons)
	}
}

// A caller that only follows revocations (a platform's sweep) holds the viewer role: it reads revocations, the signed feed, promotions and
// quarantines, and nothing else. It cannot evaluate, read decisions or change any state.
func TestAViewerReadsRevocationsAndNothingElse(t *testing.T) {
	s, priv, _ := newServer(t, true)
	const tok = "viewer-token-0123456789-abc"
	s.authenticator.RegisterAPIToken(tok, auth.RoleViewer)
	for _, path := range []string{"/api/v1/revocations", "/api/v1/revocations/feed?nonce=0123456789abcdef", "/api/v1/promotions", "/api/v1/quarantines"} {
		if rr := do(s, "GET", path, tok, nil); rr.Code != 200 {
			t.Errorf("viewer reading %s: %d %s", path, rr.Code, rr.Body)
		}
	}
	if rr := do(s, "POST", "/api/v1/evaluate", tok, evalBody(priv, digestA)); rr.Code != http.StatusForbidden {
		t.Errorf("viewer evaluating: got %d, want 403", rr.Code)
	}
	body := map[string]any{"digest": digestA, "environment": "prod"}
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/revocations"}, {"POST", "/api/v1/promotions"}, {"POST", "/api/v1/quarantines"}, {"DELETE", "/api/v1/quarantines"},
		{"POST", "/api/v1/execution-authorizations"}, {"POST", "/api/v1/execution-authorizations/x/consume"},
		{"POST", "/api/v1/execution-authorizations/x/complete"}, {"POST", "/api/v1/evaluation-authorizations"}, {"POST", "/api/v1/offline-bundles"},
		{"GET", "/api/v1/decisions"}, {"GET", "/api/v1/decisions/x/status?nonce=0123456789abcdef"},
	} {
		var b any
		if c.method != "GET" {
			b = body
		}
		if rr := do(s, c.method, c.path, tok, b); rr.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: got %d, want 403", c.method, c.path, rr.Code)
		}
	}
	revs, _ := s.store.GetRevocations("")
	proms, _ := s.store.GetPromotions("")
	quars, _ := s.store.GetQuarantines("")
	if len(revs)+len(proms)+len(quars) != 0 {
		t.Fatalf("a refused request left a record: %d revocations, %d promotions, %d quarantines", len(revs), len(proms), len(quars))
	}
}

func TestSignedAllowDecisionAndStatusEndpoint(t *testing.T) {
	s, priv, signer := newServer(t, true)
	rr := do(s, "POST", "/api/v1/evaluate", "admin-token-0123456789", evalBody(priv, digestA))
	var dec admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &dec)
	if dec.SignedDecision == nil {
		t.Fatalf("ALLOW decision is not signed: %v", dec.Reasons)
	}
	p, err := contract.Verify(*dec.SignedDecision, signer.PublicKey(), time.Now())
	if err != nil || p.DecisionID != dec.DecisionID || p.ArtifactDigest != digestA {
		t.Fatalf("signed decision: %v %+v", err, p)
	}

	status := func() (int, map[string]any) {
		rr := do(s, "GET", "/api/v1/decisions/"+dec.DecisionID+"/status?nonce=0123456789abcdef", "admin-token-0123456789", nil)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return rr.Code, m
	}
	if code, m := status(); code != 200 || m["valid"] != true {
		t.Fatalf("fresh decision: %d %v", code, m)
	}
	if rr := do(s, "GET", "/api/v1/decisions/nope/status?nonce=0123456789abcdef", "admin-token-0123456789", nil); rr.Code != 404 {
		t.Fatalf("unknown decision: %d", rr.Code)
	}
	do(s, "POST", "/api/v1/revocations", "admin-token-0123456789", map[string]any{"digest": digestA, "environment": "prod"})
	if code, m := status(); code != 200 || m["valid"] != false || m["status"] != "revoked" {
		t.Fatalf("revoked decision still valid: %d %v", code, m)
	}
	// The same artifact now evaluates to DENY.
	rr = do(s, "POST", "/api/v1/evaluate", "admin-token-0123456789", evalBody(priv, digestA))
	var d2 admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &d2)
	if d2.Decision != admission.Deny || d2.SignedDecision != nil {
		t.Fatalf("revoked artifact: %s signed=%v", d2.Decision, d2.SignedDecision != nil)
	}
}

func TestDecisionIDsAreUnique(t *testing.T) {
	s, _, _ := newServer(t, true)
	d := admission.Decision{DecisionID: "dup", Decision: admission.Allow}
	if err := s.store.SaveDecision(d); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveDecision(d); err == nil {
		t.Fatal("a second decision with the same id was stored")
	}
}

func TestRequestBodyClaimsAreRejectedAsUnknownFields(t *testing.T) {
	s, _, _ := newServer(t, true)
	body := []byte(`{"subject":{"name":"s","version":"1.0.0","digest":"` + digestA + `"},"environment":"prod","evidence":{"subject_digest":"` + digestA + `","signature_verified":true},"approvals":["x"]}`)
	req := httptest.NewRequest("POST", "/api/v1/evaluate", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer admin-token-0123456789")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("got %d", rr.Code)
	}
}

func TestReadyzHealthProbe(t *testing.T) {
	s, _, _ := newServer(t, true)
	rr := do(s, "GET", "/readyz", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /readyz, got %d body=%s", rr.Code, rr.Body.String())
	}
}
