package admission

import (
	"errors"
	"testing"
	"time"
)

// idLedger is a revocation ledger keyed by identifier, optionally tenant-scoped (TenantRevocationChecker).
type idLedger struct {
	ids map[string]string // identifier -> tenant ("" = every tenant)
	err error
}

func (l idLedger) IsRevoked(id, env string) (bool, error) {
	if l.err != nil {
		return false, l.err
	}
	_, ok := l.ids[id]
	return ok, nil
}

type scopedLedger struct{ idLedger }

func (l scopedLedger) IsRevokedFor(id, env, tenant string) (bool, error) {
	if l.err != nil {
		return false, l.err
	}
	t, ok := l.ids[id]
	return ok && (t == "" || tenant == "" || t == tenant), nil
}

func (fx fixture) evaluateWith(req EvaluationRequest, requester string, rc RevocationChecker) Decision {
	e := New(fx.pol).WithSigner(fx.signer).WithRevocations(rc)
	e.Now = func() time.Time { return t0.Add(time.Minute) }
	return e.EvaluateAs(req, requester)
}

func TestApprovalRevocationByDigestAndApproverKey(t *testing.T) {
	fx := newFixture(t)
	req := fx.approvalReq(t, nil, fx.apPriv, "alice")
	dig, err := ApprovalDigest(req.ApprovalRecords[0])
	if err != nil {
		t.Fatal(err)
	}
	// unrevoked: ALLOW, and the decision records the approval it used
	d := fx.evaluateWith(req, "jwt:bob", idLedger{ids: map[string]string{}})
	if d.Decision != Allow || len(d.ApprovalDigests) != 1 || d.ApprovalDigests[0] != dig || len(d.ApproverKeyIDs) != 1 || d.ApproverKeyIDs[0] != "alice" {
		t.Fatalf("%s %v digests=%v keys=%v", d.Decision, d.Reasons, d.ApprovalDigests, d.ApproverKeyIDs)
	}
	for _, id := range []string{"approval:" + dig, "key:alice"} {
		d := fx.evaluateWith(req, "jwt:bob", idLedger{ids: map[string]string{id: ""}})
		if d.Decision != Deny || !hasCode(d, "SKGATE-APPROVAL-REVOKED") || d.SignedDecision != nil {
			t.Errorf("revoked %s: %s %v", id, d.Decision, d.Reasons)
		}
	}
	// another approval's revocation does not touch this one
	if d := fx.evaluateWith(req, "jwt:bob", idLedger{ids: map[string]string{"approval:sha256:00": ""}}); d.Decision != Allow {
		t.Errorf("unrelated approval revocation: %s %v", d.Decision, d.Reasons)
	}
	// a ledger that cannot answer refuses the approval (fail closed)
	if d := fx.evaluateWith(req, "jwt:bob", idLedger{err: errors.New("down")}); d.Decision == Allow {
		t.Errorf("approval used with an unavailable ledger: %v", d.Reasons)
	}
}

func TestRevokedReviewApprovalIsDenied(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Assurance.ReviewRequiresApproval = true
	req := fx.reviewReq(t, nil, nil, "alice", true)
	dig, _ := ApprovalDigest(req.ApprovalRecords[0])
	if d := fx.evaluateWith(req, "jwt:bob", idLedger{ids: map[string]string{}}); d.Decision != Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	d := fx.evaluateWith(req, "jwt:bob", idLedger{ids: map[string]string{"approval:" + dig: ""}})
	if d.Decision != Deny || !hasCode(d, "SKGATE-APPROVAL-REVOKED") {
		t.Fatalf("revoked review approval: %s %v", d.Decision, d.Reasons)
	}
}

func TestApprovalDigestIsThePayloadDigest(t *testing.T) {
	fx := newFixture(t)
	a := fx.approvalReq(t, nil, fx.apPriv, "alice").ApprovalRecords[0]
	b := a
	b.Signatures = nil // the identity does not depend on the signatures
	da, _ := ApprovalDigest(a)
	db, _ := ApprovalDigest(b)
	if da != db || len(da) != len("sha256:")+64 {
		t.Fatalf("%s %s", da, db)
	}
	c := fx.approvalReq(t, func(p *ApprovalPayload) { p.ApprovalID = "ap-2" }, fx.apPriv, "alice").ApprovalRecords[0]
	if dc, _ := ApprovalDigest(c); dc == da {
		t.Fatal("two approvals share a digest")
	}
	bad := a
	bad.Payload = "%%%"
	if _, err := ApprovalDigest(bad); err == nil {
		t.Fatal("non-base64 payload accepted")
	}
}

// The evaluator asks a tenant-scoped ledger with the request's tenant, and falls back to the tenant-blind question otherwise (fail closed).
func TestEvaluatorUsesTheTenantScopedLedger(t *testing.T) {
	fx := newFixture(t)
	req := fx.approvalReq(t, nil, fx.apPriv, "alice")
	led := idLedger{ids: map[string]string{subj: "t1"}}
	for _, c := range []struct {
		tenant string
		rc     RevocationChecker
		want   string
	}{
		{"t2", scopedLedger{led}, Allow}, // t1's revocation does not touch t2
		{"t1", scopedLedger{led}, Deny},
		{"", scopedLedger{led}, Deny}, // untenanted: every tenant's revocation counts
		{"t2", led, Deny},             // tenant-blind ledger: fail closed
	} {
		r := req
		r.Tenant = c.tenant
		if d := fx.evaluateWith(r, "jwt:bob", c.rc); d.Decision != c.want {
			t.Errorf("tenant %q scoped=%T: %s %v", c.tenant, c.rc, d.Decision, d.Reasons)
		}
	}
}
