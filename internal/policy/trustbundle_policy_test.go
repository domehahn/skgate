package policy

import (
	"strings"
	"testing"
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
