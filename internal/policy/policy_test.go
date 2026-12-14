package policy

import (
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

func TestValidateRejectsNoTrustedSigner(t *testing.T) {
	p := Policy{SchemaVersion: "1.0.0", Name: "p", Environments: []string{"prod"}, Assurance: AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0"}, Signatures: SignaturePolicy{Required: true}, Risk: RiskPolicy{Maximum: "low"}, Runtime: RuntimePolicy{TimeoutSeconds: 1, MaxOutputBytes: 1}}
	if p.Validate() == nil {
		t.Fatal("expected error")
	}
}

func TestTrustedKeyPolicyValidation(t *testing.T) {
	p := Policy{SchemaVersion: "1.0.0", Name: "p", Environments: []string{"prod"}, Assurance: AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0"}, Risk: RiskPolicy{Maximum: "low"}, Runtime: RuntimePolicy{TimeoutSeconds: 1, MaxOutputBytes: 1}}
	p.Signatures.Required = true
	if p.Validate() == nil {
		t.Fatal("required signatures without any trust configuration")
	}
	p.Signatures.TrustedKeys = []attestation.TrustedKey{{ID: "a", Algorithm: "ed25519"}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Signatures.Threshold = 2
	if p.Validate() == nil {
		t.Fatal("threshold above the number of keys")
	}
	p.Signatures.Threshold = 1
	p.Signatures.TrustedKeys = append(p.Signatures.TrustedKeys, attestation.TrustedKey{ID: "a", Algorithm: "ed25519"})
	if p.Validate() == nil {
		t.Fatal("duplicate key id")
	}
	p.Signatures.TrustedKeys = []attestation.TrustedKey{{ID: "a", Algorithm: "rsa"}}
	if p.Validate() == nil {
		t.Fatal("unsupported algorithm")
	}
}
