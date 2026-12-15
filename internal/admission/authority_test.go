package admission

import (
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil"
)

// A valid signature alone proves nothing about the signer's authority: these tests sign correct payloads with keys that are trusted, but for
// another purpose or another scope, and expect a refusal.

func inToto(digest string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + strings.TrimPrefix(digest, "sha256:") + `"}}],"predicateType":"x","predicate":{}}`)
}

func TestEvidenceFromAKeyWithAnotherPurposeIsRefused(t *testing.T) {
	for _, purpose := range []string{attestation.PurposeBuilder, attestation.PurposeApprover} {
		fx := newFixture(t)
		otherPriv, otherKey := testutil.KeyFor(t, "other", purpose)
		fx.pol.Signatures.TrustedKeys = append(fx.pol.Signatures.TrustedKeys, otherKey)
		if err := fx.pol.Validate(); err != nil {
			t.Fatal(err)
		}
		r := fx.req(testutil.Clean(subj, t0))
		r.Evidence.SecurityEvidence = testutil.Sign(testutil.Clean(subj, t0), otherPriv, "other")
		d := fx.evaluate(r, "jwt:bob")
		if d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
			t.Errorf("evidence signed by a %s key: %s %v", purpose, d.Decision, d.Reasons)
		}
		// control: the same evidence signed by the evidence provider is admitted
		if d := fx.evaluate(fx.req(testutil.Clean(subj, t0)), "jwt:bob"); d.Decision != Allow {
			t.Fatalf("control: %s %v", d.Decision, d.Reasons)
		}
	}
}

func TestProvenanceAndSignatureNeedABuilderKey(t *testing.T) {
	fx := newFixture(t)
	bPriv, bKey := testutil.KeyFor(t, "builder", attestation.PurposeBuilder)
	fx.pol.Signatures.TrustedKeys = append(fx.pol.Signatures.TrustedKeys, bKey)
	fx.pol.Provenance.Required = true
	fx.pol.Signatures.Required = true
	if err := fx.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	stmt := inToto(subj)
	good := fx.req(testutil.Clean(subj, t0))
	good.Evidence.DSSEEnvelope = testutil.SignRaw(inTotoPayloadType, stmt, bPriv, "builder")
	if d := fx.evaluate(good, "jwt:bob"); d.Decision != Allow {
		t.Fatalf("control (builder-signed provenance): %s %v", d.Decision, d.Reasons)
	}
	// the evidence provider's key signs a perfectly valid in-toto statement about the right artifact: it is not a builder
	bad := fx.req(testutil.Clean(subj, t0))
	bad.Evidence.DSSEEnvelope = testutil.SignRaw(inTotoPayloadType, stmt, fx.evPriv, "evidence-key")
	d := fx.evaluate(bad, "jwt:bob")
	if d.Decision != Deny || !hasCode(d, "SKGATE-PROVENANCE-INVALID") || !hasCode(d, "SKGATE-DSSE-INVALID") {
		t.Fatalf("provenance from an evidence-provider key: %s %v", d.Decision, d.Reasons)
	}
}

func TestApprovalFromTrustedKeysWithApproverPurpose(t *testing.T) {
	fx := newFixture(t)
	// the approver lives in signatures.trusted_keys (purpose approver) instead of capabilities.approver_keys
	fx.pol.Signatures.TrustedKeys = append(fx.pol.Signatures.TrustedKeys, approverFromCaps(fx))
	fx.pol.Capabilities.ApproverKeys = nil
	if err := fx.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := fx.evaluate(fx.approvalReq(t, nil, fx.apPriv, "alice"), "jwt:bob"); d.Decision != Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func approverFromCaps(fx fixture) attestation.TrustedKey {
	k := fx.pol.Capabilities.ApproverKeys[0]
	k.Purpose = attestation.PurposeApprover
	return k
}

func TestAnApproversSignatureIsNotEvidenceAndABuilderIsNotAnApprover(t *testing.T) {
	fx := newFixture(t)
	bPriv, bKey := testutil.KeyFor(t, "builder", attestation.PurposeBuilder)
	fx.pol.Signatures.TrustedKeys = append(fx.pol.Signatures.TrustedKeys, bKey)
	// a builder key signing an otherwise perfect approval
	if d := fx.evaluate(fx.approvalReq(t, nil, bPriv, "builder"), "jwt:bob"); d.Decision != ReviewRequired {
		t.Fatalf("builder as approver: %s %v", d.Decision, d.Reasons)
	}
	// the approver key signing the evidence
	r := fx.req(testutil.Clean(subj, t0))
	r.Evidence.SecurityEvidence = testutil.Sign(testutil.Clean(subj, t0), fx.apPriv, "alice")
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Fatalf("approver as evidence provider: %s %v", d.Decision, d.Reasons)
	}
}

func scopedFixture(t *testing.T, scope *attestation.KeyScope) fixture {
	fx := newFixture(t)
	fx.pol.Environments = []string{"production", "staging"}
	fx.pol.Signatures.TrustedKeys[0].Scope = scope
	if err := fx.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	return fx
}

func TestKeyScopeEnvironment(t *testing.T) {
	fx := scopedFixture(t, &attestation.KeyScope{Environments: []string{"staging"}})
	d := fx.evaluate(fx.req(testutil.Clean(subj, t0)), "jwt:bob") // environment "production"
	if d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Fatalf("a staging-only key judged production: %s %v", d.Decision, d.Reasons)
	}
	r := fx.req(testutil.Clean(subj, t0))
	r.Environment = "staging"
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Allow {
		t.Fatalf("control: %s %v", d.Decision, d.Reasons)
	}
}

func TestKeyScopeTenant(t *testing.T) {
	fx := scopedFixture(t, &attestation.KeyScope{Tenants: []string{"acme"}})
	r := fx.req(testutil.Clean(subj, t0))
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny {
		t.Fatalf("no tenant: %s %v", d.Decision, d.Reasons)
	}
	r.Tenant = "globex"
	if d := fx.evaluate(r, "jwt:bob"); d.Decision != Deny {
		t.Fatalf("other tenant: %s %v", d.Decision, d.Reasons)
	}
	r.Tenant = "acme"
	d := fx.evaluate(r, "jwt:bob")
	if d.Decision != Allow {
		t.Fatalf("control: %s %v", d.Decision, d.Reasons)
	}
	if d.Tenant != "acme" {
		t.Fatalf("the tenant must be recorded in the decision: %q", d.Tenant)
	}
}

func TestKeyScopeArtifactNamespace(t *testing.T) {
	fx := scopedFixture(t, &attestation.KeyScope{ArtifactNamespaces: []string{"skills/payments"}})
	named := func(signedName, requestName string) EvaluationRequest {
		ev := testutil.Clean(subj, t0)
		ev.Subject.Name = signedName
		r := fx.req(ev)
		r.Subject.Name = requestName
		return r
	}
	if d := fx.evaluate(named("skills/payments/refund", "skills/payments/refund"), "jwt:bob"); d.Decision != Allow {
		t.Fatalf("in namespace: %s %v", d.Decision, d.Reasons)
	}
	if d := fx.evaluate(named("skills/payments", "skills/payments"), "jwt:bob"); d.Decision != Allow {
		t.Fatalf("the namespace itself: %s %v", d.Decision, d.Reasons)
	}
	for name, signed := range map[string]string{"outside": "skills/hr/leave", "prefix without separator": "skills/payments-evil/x", "no signed name": ""} {
		if d := fx.evaluate(named(signed, signed), "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNER-SCOPE") {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	// the request may not rename the artifact the signer judged
	if d := fx.evaluate(named("skills/payments/refund", "skills/hr/leave"), "jwt:bob"); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SUBJECT-MISMATCH") {
		t.Fatalf("renamed request: %s %v", d.Decision, d.Reasons)
	}
}

func TestThresholdCountsOnlyAuthorisedSigners(t *testing.T) {
	fx := newFixture(t)
	fx.pol.Environments = []string{"production"}
	p2, k2 := testutil.Key(t, "second")
	k2.Scope = &attestation.KeyScope{Tenants: []string{"acme"}}
	fx.pol.Signatures.TrustedKeys = append(fx.pol.Signatures.TrustedKeys, k2)
	fx.pol.Signatures.Threshold = 2
	if err := fx.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	two := func(tenant string) Decision {
		raw := testutil.Clean(subj, t0)
		env := testutil.Sign(raw, fx.evPriv, "evidence-key")
		env.Signatures = append(env.Signatures, testutil.Sign(raw, p2, "second").Signatures...)
		r := fx.req(raw)
		r.Evidence.SecurityEvidence = env
		r.Tenant = tenant
		return fx.evaluate(r, "jwt:bob")
	}
	if d := two("acme"); d.Decision != Allow {
		t.Fatalf("both signers authorised: %s %v", d.Decision, d.Reasons)
	}
	if d := two("globex"); d.Decision != Deny {
		t.Fatalf("the second signer is not authorised for this tenant, 2-of-2 must fail: %s %v", d.Decision, d.Reasons)
	}
}

func TestTenantIsSignedIntoTheDecision(t *testing.T) {
	fx := newFixture(t)
	r := fx.req(testutil.Clean(subj, t0))
	r.Tenant = "acme"
	d := fx.evaluate(r, "jwt:bob")
	if d.Decision != Allow || d.SignedDecision == nil {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	p, err := contract.Verify(*d.SignedDecision, fx.signer.PublicKey(), t0)
	if err != nil || p.Tenant != "acme" {
		t.Fatalf("signed tenant = %q (%v)", p.Tenant, err)
	}
}
