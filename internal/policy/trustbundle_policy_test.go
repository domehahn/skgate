package policy

import (
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

// A policy that asks for the trust registry lists no keys itself: inline keys next to it are refused (mixing would let a policy file override the registry),
// and production refuses a policy that does not ask for the registry at all.
func TestTrustBundlePolicyAndProduction(t *testing.T) {
	p, _ := basePolicy(t)
	p.Signatures.TrustBundle = true // still lists a trusted key
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "trust registry") {
		t.Fatalf("inline keys next to trust_bundle must be refused: %v", err)
	}
	q, _ := basePolicy(t)
	q.Signatures.TrustedKeys = nil
	q.Signatures.TrustBundle = true
	q = withProductionInvariants(q)
	if err := q.Validate(); err != nil {
		t.Fatalf("a registry-backed policy without keys is valid: %v", err)
	}
	if err := q.ValidateProduction(); err != nil {
		t.Fatalf("production accepts a registry-backed policy: %v", err)
	}
	r, _ := basePolicy(t)
	if err := r.ValidateProduction(); err == nil || !strings.Contains(err.Error(), "trust_bundle") {
		t.Fatalf("production must refuse inline keys: %v", err)
	}
}

// The production shape: signatures.required=true AND trust_bundle. It must load before the registry is installed (its keys come from there), and once
// installed the registry must still satisfy every key rule, including "signatures.required needs keys": an empty registry is refused.
func TestARegistryBackedPolicyCanRequireSignatures(t *testing.T) {
	p, k := basePolicy(t)
	p.Signatures.TrustedKeys = nil
	p.Signatures.Required = true
	p.Signatures.TrustBundle = true
	if err := p.Validate(); err != nil {
		t.Fatalf("a registry-backed policy that requires signatures must load: %v", err)
	}
	if err := withProductionInvariants(p).ValidateProduction(); err != nil {
		t.Fatalf("production accepts it: %v", err)
	}
	q, err := p.WithRegistryKeys([]attestation.TrustedKey{k}, nil)
	if err != nil {
		t.Fatalf("installing a key: %v", err)
	}
	if !q.Signatures.Required || len(q.Signatures.TrustedKeys) != 1 {
		t.Fatal("the installed policy keeps signatures.required and the registry key")
	}
	if _, err := p.WithRegistryKeys(nil, nil); err == nil || !strings.Contains(err.Error(), "trusted_identities or trusted_keys required") {
		t.Fatalf("an empty registry under signatures.required must be refused: %v", err)
	}
	r, _ := basePolicy(t)
	r.Signatures.TrustedKeys = nil
	r.Signatures.Required = true
	if r.Validate() == nil {
		t.Fatal("without trust_bundle, signatures.required still needs keys in the policy")
	}
}
