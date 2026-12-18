package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/store"
)

func tenantJWT(t *testing.T, secret []byte, sub, tenant string) string {
	t.Helper()
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := map[string]any{"sub": sub, "role": "admin", "exp": time.Now().Add(time.Hour).Unix()}
	if tenant != "" {
		claims["tenant"] = tenant
	}
	cb, _ := json.Marshal(claims)
	c := base64.RawURLEncoding.EncodeToString(cb)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(h + "." + c))
	return h + "." + c + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

type tenantFixture struct {
	authFixture
	t1, t2 string
}

func newTenantFixture(t *testing.T) tenantFixture {
	t.Helper()
	s, priv, signer := newServer(t, true)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // generated per test: no secret in the source
	s.WithAuthenticator(auth.NewAuthenticator(adminTok, secret))
	s.authenticator.RegisterAPIToken(runnerTok, auth.RoleRunner)
	s.authenticator.RegisterAPIToken(authzTok, auth.RoleAuthorizer)
	return tenantFixture{authFixture{s: s, priv: priv, signer: signer}, tenantJWT(t, secret, "alice", "t1"), tenantJWT(t, secret, "bob", "t2")}
}

func (f tenantFixture) evaluate(t *testing.T, tok, tenant string) (int, admission.Decision) {
	t.Helper()
	req := evalBody(f.priv, digestA)
	req.Tenant = tenant
	rr := do(f.s, "POST", "/api/v1/evaluate", tok, req)
	var d admission.Decision
	_ = json.Unmarshal(rr.Body.Bytes(), &d)
	return rr.Code, d
}

func (f tenantFixture) status(t *testing.T, tok, id string) (int, string) {
	t.Helper()
	rr := do(f.s, "GET", "/api/v1/decisions/"+id+"/status?nonce=nonce-0123456789abcdef", tok, nil)
	var st struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &st)
	return rr.Code, st.Status
}

// A tenant-bound caller evaluates, revokes, quarantines, lists and reads status for its own tenant only; a revocation of tenant t1 never touches
// tenant t2, while an operator (unbound) revocation applies to every tenant.
func TestTenantIsolationOverHTTP(t *testing.T) {
	f := newTenantFixture(t)

	// evaluate: a tenant-bound caller must name its own tenant
	for _, tn := range []string{"", "t2"} {
		if code, _ := f.evaluate(t, f.t1, tn); code != 403 {
			t.Errorf("t1 evaluating for tenant %q: %d, want 403", tn, code)
		}
	}
	_, d1 := f.evaluate(t, f.t1, "t1")
	_, d2 := f.evaluate(t, f.t2, "t2")
	if d1.Decision != admission.Allow || d1.Tenant != "t1" || d2.Decision != admission.Allow || d2.Tenant != "t2" {
		t.Fatalf("tenant decisions: %s/%q %v ; %s/%q %v", d1.Decision, d1.Tenant, d1.Reasons, d2.Decision, d2.Tenant, d2.Reasons)
	}

	// revoke: t1 cannot revoke for t2, and its revocation is forced to t1 (it cannot write a global one)
	if rr := do(f.s, "POST", "/api/v1/revocations", f.t1, map[string]any{"digest": digestA, "tenant": "t2"}); rr.Code != 403 {
		t.Errorf("t1 revoking for t2: %d", rr.Code)
	}
	rr := do(f.s, "POST", "/api/v1/revocations", f.t1, map[string]any{"digest": digestA, "reason": "incident"})
	var rev store.Revocation
	_ = json.Unmarshal(rr.Body.Bytes(), &rev)
	if rr.Code != 201 || rev.Tenant != "t1" {
		t.Fatalf("t1 revoke: %d %+v", rr.Code, rev)
	}

	// status: t1's decision is revoked, t2's is valid; t1 cannot see t2's decision at all
	if code, st := f.status(t, f.t1, d1.DecisionID); code != 200 || st != "revoked" {
		t.Errorf("t1 decision after t1 revocation: %d %s", code, st)
	}
	if code, st := f.status(t, f.t2, d2.DecisionID); code != 200 || st != "valid" {
		t.Errorf("t2 decision after t1 revocation: %d %s (cross-tenant leak)", code, st)
	}
	if code, st := f.status(t, f.t1, d2.DecisionID); code != 404 || st != "unknown" {
		t.Errorf("t1 reading t2's decision: %d %s", code, st)
	}
	if code, st := f.status(t, runnerTok, d2.DecisionID); code != 200 || st != "valid" {
		t.Errorf("an unbound runner reading t2's decision: %d %s", code, st)
	}

	// admission: t1 is denied, t2 still allowed
	if _, d := f.evaluate(t, f.t1, "t1"); d.Decision != admission.Deny {
		t.Errorf("t1 admission after its revocation: %s", d.Decision)
	}
	if _, d := f.evaluate(t, f.t2, "t2"); d.Decision != admission.Allow {
		t.Errorf("t2 admission after t1's revocation: %s %v", d.Decision, d.Reasons)
	}
	// an untenanted admission is denied by any tenant's revocation (fail closed)
	if _, d := f.evaluate(t, adminTok, ""); d.Decision != admission.Deny {
		t.Errorf("untenanted admission after t1's revocation: %s", d.Decision)
	}

	// authorizations: t1 cannot issue for t2's decision; t2 can
	if resp, _, _ := f.issue(t, f.t1, map[string]any{"decision_id": d2.DecisionID, "run_id": "run-x", "commands": []string{"git"}}); resp.StatusCode != 404 {
		t.Errorf("t1 issuing for t2's decision: %d", resp.StatusCode)
	}
	resp, out, raw := f.issue(t, f.t2, map[string]any{"decision_id": d2.DecisionID, "run_id": "run-t2", "commands": []string{"git"}})
	if resp.StatusCode != 201 {
		t.Fatalf("t2 issuing for its decision: %d %v", resp.StatusCode, raw)
	}
	if code, _ := f.consume(out.AuthorizationID, cbody("run-t2", attempt1), f.t1); code != 404 {
		t.Errorf("t1 consuming t2's authorization: %d", code)
	}
	if code, m := f.consume(out.AuthorizationID, cbody("run-t2", attempt1), f.t2); code != 200 {
		t.Errorf("t2 consuming its authorization after t1's revocation: %d %v", code, m)
	}

	// listings: t2 does not see t1's revocation or decision; the operator sees everything
	var revs []store.Revocation
	_ = json.Unmarshal(do(f.s, "GET", "/api/v1/revocations", f.t2, nil).Body.Bytes(), &revs)
	if len(revs) != 0 {
		t.Errorf("t2 sees another tenant's revocations: %+v", revs)
	}
	_ = json.Unmarshal(do(f.s, "GET", "/api/v1/revocations", adminTok, nil).Body.Bytes(), &revs)
	if len(revs) != 1 {
		t.Errorf("the operator listing: %+v", revs)
	}
	var decs []admission.Decision
	_ = json.Unmarshal(do(f.s, "GET", "/api/v1/decisions", f.t1, nil).Body.Bytes(), &decs)
	for _, d := range decs {
		if d.Tenant == "t2" {
			t.Errorf("t1 lists t2's decision %s", d.DecisionID)
		}
	}

	// an operator revocation without a tenant applies to every tenant
	if rr := do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": digestA}); rr.Code != 201 {
		t.Fatalf("operator revoke: %d", rr.Code)
	}
	if _, st := f.status(t, f.t2, d2.DecisionID); st != "revoked" {
		t.Errorf("t2 decision after a global revocation: %s", st)
	}
}

func TestTenantQuarantineCannotBeLiftedByAnotherTenant(t *testing.T) {
	f := newTenantFixture(t)
	_, d2 := f.evaluate(t, f.t2, "t2")
	if rr := do(f.s, "POST", "/api/v1/quarantines", f.t2, map[string]any{"digest": digestA}); rr.Code != 201 {
		t.Fatalf("t2 quarantine: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(f.s, "POST", "/api/v1/quarantines", f.t1, map[string]any{"digest": digestA, "tenant": "t2"}); rr.Code != 403 {
		t.Errorf("t1 quarantining for t2: %d", rr.Code)
	}
	if rr := do(f.s, "DELETE", "/api/v1/quarantines?id="+digestA, f.t1, nil); rr.Code != 200 {
		t.Fatalf("t1 unquarantine call: %d", rr.Code)
	}
	if _, st := f.status(t, f.t2, d2.DecisionID); st != "quarantined" {
		t.Errorf("t1 lifted t2's quarantine: status %s", st)
	}
	if rr := do(f.s, "DELETE", "/api/v1/quarantines?id="+digestA, f.t2, nil); rr.Code != 200 {
		t.Fatalf("t2 unquarantine: %d", rr.Code)
	}
	if _, st := f.status(t, f.t2, d2.DecisionID); st != "valid" {
		t.Errorf("t2 could not lift its own quarantine: status %s", st)
	}
}

func TestTenantPromotionIsBoundToTheCallerTenant(t *testing.T) {
	f := newTenantFixture(t)
	_, d2 := f.evaluate(t, f.t2, "t2")
	body := map[string]any{"decision_id": d2.DecisionID, "digest": digestA, "environment": "prod"}
	if rr := do(f.s, "POST", "/api/v1/promotions", f.t1, body); rr.Code == 201 {
		t.Error("t1 promoted t2's decision")
	}
	body["tenant"] = "t2"
	if rr := do(f.s, "POST", "/api/v1/promotions", f.t1, body); rr.Code != 403 {
		t.Errorf("t1 promoting for tenant t2: %d", rr.Code)
	}
	rr := do(f.s, "POST", "/api/v1/promotions", f.t2, body)
	var p store.Promotion
	_ = json.Unmarshal(rr.Body.Bytes(), &p)
	if rr.Code != 201 || p.Tenant != "t2" {
		t.Errorf("t2 promoting its decision: %d %s", rr.Code, rr.Body.String())
	}
	var proms []store.Promotion
	_ = json.Unmarshal(do(f.s, "GET", "/api/v1/promotions", f.t1, nil).Body.Bytes(), &proms)
	if len(proms) != 0 {
		t.Errorf("t1 sees t2's promotions: %+v", proms)
	}
}
