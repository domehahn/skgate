package policy

import (
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil"
)

func basePolicy(t *testing.T) (Policy, attestation.TrustedKey) {
	_, k := testutil.Key(t, "a")
	return Policy{SchemaVersion: "1.0.0", Name: "p", Environments: []string{"prod"}, Assurance: AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0"}, Signatures: SignaturePolicy{TrustedKeys: []attestation.TrustedKey{k}}, Risk: RiskPolicy{Maximum: "low"}, Runtime: RuntimePolicy{TimeoutSeconds: 1, MaxOutputBytes: 1}}, k
}

// withProductionInvariants sets the assurance switches every production policy must carry (ValidateProduction refuses a policy without them).
func withProductionInvariants(p Policy) Policy {
	p.Assurance.RequireEvaluation, p.Assurance.RequireComplete, p.Assurance.RequireTreeDigest, p.Assurance.RequireSBOM = true, true, true, true
	p.Signatures.Required, p.Provenance.Required = true, true
	// the production baseline (ProductionBaselineViolations)
	p.Capabilities.Deny = append(append([]string(nil), p.Capabilities.Deny...), ProductionDeniedCapabilities()...)
	p.Capabilities.ApprovalRequired = append(append([]string(nil), p.Capabilities.ApprovalRequired...), ProductionApprovalCapabilities()...)
	return p
}

func TestSignedEvidenceNeedsTrustedKeys(t *testing.T) {
	p, _ := basePolicy(t)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Signatures.TrustedKeys = nil
	if p.Validate() == nil {
		t.Fatal("a policy without trusted evidence keys must be invalid")
	}
	p.Assurance.AllowUnsignedEvidence = true
	if err := p.Validate(); err != nil {
		t.Fatalf("the test-only switch must make the policy loadable: %v", err)
	}
	if p.ValidateProduction() == nil {
		t.Fatal("allow_unsigned_evidence must be refused in production")
	}
}

func TestApproverKeysMustDifferFromEvidenceKeys(t *testing.T) {
	p, k := basePolicy(t)
	_, ap := testutil.KeyFor(t, "approver", attestation.PurposeApprover)
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{ap}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	same := k
	same.Purpose = attestation.PurposeApprover
	same.ID = "approver-same"
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{same}
	if p.Validate() == nil {
		t.Fatal("an evidence key must not also be an approver key (separation of duties)")
	}
}

func TestValidateRejectsNoTrustedSigner(t *testing.T) {
	p, _ := basePolicy(t)
	p.Signatures = SignaturePolicy{Required: true}
	if p.Validate() == nil {
		t.Fatal("expected error")
	}
}

func TestTrustedKeyPolicyValidation(t *testing.T) {
	p, k := basePolicy(t)
	p.Signatures.TrustedKeys = nil
	p.Signatures.Required = true
	if p.Validate() == nil {
		t.Fatal("required signatures without any trust configuration")
	}
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Signatures.Threshold = 2
	if p.Validate() == nil {
		t.Fatal("threshold above the number of keys")
	}
	p.Signatures.Threshold = 1
	p.Signatures.TrustedKeys = append(p.Signatures.TrustedKeys, k)
	if p.Validate() == nil {
		t.Fatal("duplicate key id")
	}
	p.Signatures.TrustedKeys = []attestation.TrustedKey{{ID: "a", Algorithm: "rsa", PublicKeyPEM: k.PublicKeyPEM}}
	if p.Validate() == nil {
		t.Fatal("unsupported algorithm")
	}
}
