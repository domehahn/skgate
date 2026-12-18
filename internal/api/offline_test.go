package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/pkg/offline"
	"github.com/domehahn/skgate/pkg/revfeed"
)

func offlineFixture(t *testing.T, ttl int) tenantFixture {
	t.Helper()
	f := newTenantFixture(t)
	f.s.evaluator.Policy.Offline = &policy.OfflinePolicy{MaxTTLSeconds: ttl}
	f.s.evaluator = f.s.evaluator.WithGateID("gate-off")
	_, d := f.evaluate(t, adminTok, "")
	if d.Decision != admission.Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	f.dec = d
	return f
}

func (f tenantFixture) bundle(t *testing.T, tok string, body map[string]any) (int, offline.Bundle) {
	t.Helper()
	rr := do(f.s, "POST", "/api/v1/offline-bundles", tok, body)
	var out struct {
		SignedBundle revfeed.Envelope `json:"signed_bundle"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if rr.Code != 201 {
		return rr.Code, offline.Bundle{}
	}
	b, err := offline.Verify(out.SignedBundle, offline.Options{PublicKey: f.signer.PublicKey(), GateID: "gate-off", RequireProduction: true})
	if err != nil {
		t.Fatalf("bundle does not verify: %v", err)
	}
	return rr.Code, b
}

func TestOfflineBundleIssuance(t *testing.T) {
	f := offlineFixture(t, 3600)
	code, b := f.bundle(t, authzTok, map[string]any{"decision_ids": []string{f.dec.DecisionID}, "ttl_seconds": 600})
	if code != 201 || len(b.Entries) != 1 || b.Entries[0].ArtifactDigest != digestA {
		t.Fatalf("%d %+v", code, b)
	}
	exp, _ := time.Parse(time.RFC3339, b.ExpiresAt)
	iss, _ := time.Parse(time.RFC3339, b.IssuedAt)
	if exp.Sub(iss) > 600*time.Second || exp.After(f.dec.ExpiresAt) {
		t.Errorf("lifetime: %s..%s (decision %s)", b.IssuedAt, b.ExpiresAt, f.dec.ExpiresAt)
	}
	if _, ok := b.Allows(digestA, "prod", "", iss.Add(time.Second)); !ok {
		t.Error("the bundle does not admit its decision")
	}
	// the key revoked AFTER issuance is in the snapshot of the next bundle, and the decision is then refused at issuance
	if rr := do(f.s, "POST", "/api/v1/revocations", adminTok, map[string]any{"digest": "key:ev-1"}); rr.Code != 201 {
		t.Fatal(rr.Code)
	}
	if code, _ := f.bundle(t, authzTok, map[string]any{"decision_ids": []string{f.dec.DecisionID}, "ttl_seconds": 600}); code != 403 {
		t.Errorf("bundle for a revoked decision: %d", code)
	}
}

func TestOfflineBundleRefusals(t *testing.T) {
	f := offlineFixture(t, 600)
	ok := map[string]any{"decision_ids": []string{f.dec.DecisionID}, "ttl_seconds": 60}
	for name, c := range map[string]struct {
		tok  string
		body map[string]any
		want int
	}{
		"ttl beyond policy": {authzTok, map[string]any{"decision_ids": []string{f.dec.DecisionID}, "ttl_seconds": 601}, 400},
		"no decisions":      {authzTok, map[string]any{"decision_ids": []string{}, "ttl_seconds": 60}, 400},
		"unknown decision":  {authzTok, map[string]any{"decision_ids": []string{"nope"}, "ttl_seconds": 60}, 404},
		"runner role":       {runnerTok, ok, 403},
		"extra field":       {authzTok, map[string]any{"decision_ids": []string{f.dec.DecisionID}, "ttl_seconds": 60, "expires_at": "2099-01-01T00:00:00Z"}, 400},
	} {
		if code, _ := f.bundle(t, c.tok, c.body); code != c.want {
			t.Errorf("%s: %d want %d", name, code, c.want)
		}
	}
	// a tenant-bound caller gets no bundle for another tenant's decision
	_, d2 := f.evaluate(t, f.t2, "t2")
	if code, _ := f.bundle(t, f.t1, map[string]any{"decision_ids": []string{d2.DecisionID}, "ttl_seconds": 60}); code != 404 {
		t.Errorf("t1 bundling t2's decision: %d", code)
	}
	// without policy.offline nothing is issued
	f.s.evaluator.Policy.Offline = nil
	if code, _ := f.bundle(t, authzTok, ok); code != 403 {
		t.Errorf("offline not enabled: %d", code)
	}
}
