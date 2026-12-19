package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
)

// testdata/skil-tree-evidence.json was produced by the REAL skil CLI of skil PR #131 after commit f18e1ef (subject.tree_digest):
//
//	skil package build tests/fixtures/clean-skill --output skill.tgz
//	skil package sign / skil provenance create (author key)  ->  skil evidence emit skill.tgz --runner-id ci-runner-1 --osv --osv-offline --osv-cache osv.json
//	    --yara-builtin --trusted-keys author-keys.json --package-signature ... --provenance ... --signing-key evidence.pem
//
// It is a package with ONE low finding: verdict REVIEW, and honestly complete=false (no evaluation result, no executed provenance check).
const (
	realPkg  = "sha256:266c5fc96389d79f5c62fac404fa6043c0c152cbff1f7561297470873dadbdad"
	realTree = "sha256:6d1d2bc98c5e02db332cfaa64f47f42d0da96bb01dda874f821a52ce91dc3335"
)

var realNow = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

type realFixture struct {
	pol    policy.Policy
	env    attestation.DSSEEnvelope
	apPriv ed25519.PrivateKey
	signer *contract.Signer
}

func newRealFixture(t *testing.T, requireComplete bool) realFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/skil-tree-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pemB, _ := os.ReadFile("testdata/skil-tree-evidence-key.pem")
	apPriv, apKey := testutil.KeyFor(t, "alice", attestation.PurposeApprover)
	p := basePolicy()
	p.Assurance.AllowUnsignedEvidence = false
	p.Assurance.MinimumVersion = "0.1.0"
	p.Assurance.RequireComplete = requireComplete
	p.Assurance.RequireTreeDigest = true
	p.Assurance.ReviewRequiresApproval = true
	p.Signatures.TrustedKeys = []attestation.TrustedKey{{ID: env.Signatures[0].KeyID, Purpose: attestation.PurposeEvidenceProvider, Algorithm: attestation.AlgEd25519, PublicKeyPEM: string(pemB)}}
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{apKey}
	p.Capabilities.ApprovalRequired = nil
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	f := filepath.Join(t.TempDir(), "k")
	_ = fsutil.WritePrivateFile(f, []byte(hex.EncodeToString(sk)))
	signer, err := contract.LoadSigner(f, "")
	if err != nil {
		t.Fatal(err)
	}
	return realFixture{p, env, apPriv, signer}
}

func (f realFixture) eval(digest string, approvals []attestation.DSSEEnvelope, requester string) Decision {
	e := New(f.pol).WithSigner(f.signer)
	e.Now = func() time.Time { return realNow }
	return e.EvaluateAs(EvaluationRequest{
		Subject: ArtifactSubject{Name: "safe-reviewer", Version: "1.0.0", Digest: digest}, Environment: "production",
		Evidence:        Evidence{SubjectDigest: digest, SecurityEvidence: &f.env},
		ApprovalRecords: approvals,
	}, requester)
}

func (f realFixture) approval(t *testing.T, digest, capability string) attestation.DSSEEnvelope {
	t.Helper()
	env, err := SignApproval(ApprovalPayload{ApprovalID: "ap-real", SubjectDigest: digest, Environment: "production", Capability: capability,
		PolicyDigest: policyDigest(f.pol), ApprovedAt: realNow.Add(-time.Minute), ExpiresAt: realNow.Add(time.Hour)}, f.apPriv, "alice")
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// S-19 with the real evidence: completeness stays mandatory, REVIEW needs a signed approval of accept-review-verdict.
func TestRealSkilReviewEvidence(t *testing.T) {
	strict := newRealFixture(t, true)
	// complete is NOT relaxed by review_requires_approval: the same evidence is incomplete -> DENY, approval or not
	d := strict.eval(realPkg, []attestation.DSSEEnvelope{strict.approval(t, realPkg, policy.ReviewApprovalCapability)}, "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-ASSURANCE-INCOMPLETE") || d.SignedDecision != nil {
		t.Fatalf("require_complete=true: %s %v", d.Decision, d.Reasons)
	}

	f := newRealFixture(t, false) // a policy that does not require completeness, to isolate the review semantics
	if d := f.eval(realPkg, nil, "jwt:bob"); d.Decision != ReviewRequired || !hasCode(d, "SKGATE-REVIEW-APPROVAL-REQUIRED") || d.SignedDecision != nil {
		t.Fatalf("REVIEW without approval: %s %v", d.Decision, d.Reasons)
	}
	d = f.eval(realPkg, []attestation.DSSEEnvelope{f.approval(t, realPkg, policy.ReviewApprovalCapability)}, "jwt:bob")
	if d.Decision != Allow || d.SignedDecision == nil {
		t.Fatalf("REVIEW with a signed approval: %s %v", d.Decision, d.Reasons)
	}
	// S-18: the signed decision binds the TREE digest and names the package digest
	p, err := contract.Verify(*d.SignedDecision, f.signer.PublicKey(), realNow)
	if err != nil || p.ArtifactDigest != realTree || p.PackageDigest != realPkg || p.RuntimePolicy.ArtifactDigest != realTree {
		t.Fatalf("%v %+v", err, p)
	}
	// self-approval (the approver is the requester) and a wrong-digest approval are DENY
	if d := f.eval(realPkg, []attestation.DSSEEnvelope{f.approval(t, realPkg, policy.ReviewApprovalCapability)}, "alice"); d.Decision != Deny || !hasCode(d, "SKGATE-REVIEW-APPROVAL-INVALID") {
		t.Fatalf("self-approval: %s %v", d.Decision, d.Reasons)
	}
	wrong := "sha256:" + "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"[:64]
	if d := f.eval(realPkg, []attestation.DSSEEnvelope{f.approval(t, wrong, policy.ReviewApprovalCapability)}, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-REVIEW-APPROVAL-INVALID") {
		t.Fatalf("wrong-digest approval: %s %v", d.Decision, d.Reasons)
	}
	// the policy switch off: the same evidence is a plain DENY (today's behaviour)
	f.pol.Assurance.ReviewRequiresApproval = false
	if d := f.eval(realPkg, nil, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-ASSURANCE-FAILED") {
		t.Fatalf("switch off: %s %v", d.Decision, d.Reasons)
	}
}
