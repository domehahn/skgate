package policy

import (
	"strings"
	"testing"
)

// productionReady is a registry-backed policy with every production invariant set: ValidateProduction accepts it.
func productionReady(t *testing.T) Policy {
	p, _ := basePolicy(t)
	p.Signatures.TrustedKeys = nil
	p.Signatures.TrustBundle = true
	return withProductionInvariants(p)
}

func TestProductionAcceptsAPolicyWithEveryInvariant(t *testing.T) {
	p := productionReady(t)
	if err := p.ValidateProduction(); err != nil {
		t.Fatalf("a policy with require_evaluation, require_complete and require_tree_digest: %v", err)
	}
	if m := p.MissingProductionInvariants(); len(m) != 0 {
		t.Fatalf("nothing is missing: %v", m)
	}
}

// Each invariant on its own: dropping it makes production refuse the policy and name exactly that switch. The policy stays valid outside production.
func TestProductionRefusesEachMissingInvariant(t *testing.T) {
	for name, drop := range map[string]func(*Policy){
		"assurance.require_evaluation":  func(p *Policy) { p.Assurance.RequireEvaluation = false },
		"assurance.require_complete":    func(p *Policy) { p.Assurance.RequireComplete = false },
		"assurance.require_tree_digest": func(p *Policy) { p.Assurance.RequireTreeDigest = false },
		"assurance.require_sbom":        func(p *Policy) { p.Assurance.RequireSBOM = false },
		"signatures.required":           func(p *Policy) { p.Signatures.Required = false },
		"provenance.required":           func(p *Policy) { p.Provenance.Required = false },
	} {
		p := productionReady(t)
		drop(&p)
		err := p.ValidateProduction()
		if err == nil || !strings.Contains(err.Error(), name+"=true") {
			t.Errorf("%s=false: production must refuse and name it: %v", name, err)
		}
		for other := range map[string]bool{"assurance.require_evaluation": true, "assurance.require_complete": true, "assurance.require_tree_digest": true,
			"assurance.require_sbom": true, "signatures.required": true, "provenance.required": true} {
			if other != name && err != nil && strings.Contains(err.Error(), other+"=true") {
				t.Errorf("%s=false: the error also names %s, which is set: %v", name, other, err)
			}
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s=false is still a valid NON-production policy: %v", name, err)
		}
	}
	// all missing: all are named
	p := productionReady(t)
	p.Assurance = AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0"}
	p.Signatures.Required, p.Provenance.Required = false, false
	err := p.ValidateProduction()
	for _, n := range []string{"require_evaluation", "require_complete", "require_tree_digest", "require_sbom", "signatures.required", "provenance.required"} {
		if err == nil || !strings.Contains(err.Error(), n) {
			t.Errorf("all missing: %s not named: %v", n, err)
		}
	}
}

// D7: scripted_evaluation_environments may only name the policy's own "dev" environment, and production refuses the switch altogether.
func TestScriptedEvaluationEnvironmentsIsDevOnly(t *testing.T) {
	p, _ := basePolicy(t)
	p.Environments = []string{"dev", "staging", "prod"}
	p.Assurance.ScriptedEvaluationEnvironments = []string{"dev"}
	if err := p.Validate(); err != nil {
		t.Fatalf("dev: %v", err)
	}
	if !p.AcceptsScriptedEvaluation("dev") || p.AcceptsScriptedEvaluation("staging") || p.AcceptsScriptedEvaluation("prod") {
		t.Fatal("only dev accepts a scripted evaluation")
	}
	for _, env := range []string{"staging", "prod", "production", "development", "DEV", "dev-local"} {
		q := p
		q.Environments = append(append([]string(nil), p.Environments...), env)
		q.Assurance.ScriptedEvaluationEnvironments = []string{env}
		if err := q.Validate(); err == nil || !strings.Contains(err.Error(), "scripted_evaluation_environments") {
			t.Errorf("%q must be refused: %v", env, err)
		}
	}
	q := p
	q.Environments = []string{"staging"}
	q.Assurance.ScriptedEvaluationEnvironments = []string{"dev"}
	if err := q.Validate(); err == nil {
		t.Error("dev must be an environment the policy serves")
	}
	// not configured: dev does not accept scripted either
	r := p
	r.Assurance.ScriptedEvaluationEnvironments = nil
	if r.AcceptsScriptedEvaluation("dev") {
		t.Error("an unconfigured dev environment must not accept a scripted evaluation")
	}
	prod := productionReady(t)
	prod.Environments = []string{"prod", "dev"}
	prod.Assurance.ScriptedEvaluationEnvironments = []string{"dev"}
	if err := prod.ValidateProduction(); err == nil || !strings.Contains(err.Error(), "scripted_evaluation_environments") {
		t.Fatalf("production must refuse scripted_evaluation_environments: %v", err)
	}
}

func TestOfflinePolicyBounds(t *testing.T) {
	for ttl, ok := range map[int]bool{59: false, 60: true, MaxOfflineTTLSeconds: true, MaxOfflineTTLSeconds + 1: false} {
		p := productionReady(t)
		p.Offline = &OfflinePolicy{MaxTTLSeconds: ttl}
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("max_ttl_seconds %d: %v", ttl, err)
		}
	}
}
