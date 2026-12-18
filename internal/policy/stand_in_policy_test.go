package policy

import (
	"strings"
	"testing"
)

// A production policy (registry-backed, otherwise valid) that lists stand-in environments is refused for exactly that reason, and a stand-in environment
// must be one the policy serves and never a production-named one.
func TestProductionRefusesStandInEnvironments(t *testing.T) {
	p, _ := basePolicy(t)
	p.Signatures.TrustedKeys = nil
	p.Signatures.TrustBundle = true
	p = withProductionInvariants(p)
	if err := p.ValidateProduction(); err != nil {
		t.Fatalf("baseline production policy: %v", err)
	}
	p.Environments = []string{"prod", "staging"}
	p.Assurance.StandInEnvironments = []string{"staging"}
	if err := p.Validate(); err != nil {
		t.Fatalf("a served non-production stand-in environment is valid: %v", err)
	}
	if err := p.ValidateProduction(); err == nil || !strings.Contains(err.Error(), "stand_in_environments") {
		t.Fatalf("production must refuse stand-in environments: %v", err)
	}
	for name, env := range map[string]string{"production-named": "production", "short production name": "PROD", "not served": "elsewhere"} {
		q := p
		q.Assurance.StandInEnvironments = []string{env}
		if err := q.Validate(); err == nil || !strings.Contains(err.Error(), "stand_in_environments") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
