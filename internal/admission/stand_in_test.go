package admission

import "testing"

// A stand-in evaluation (or an unlabelled / unknown adapter) never counts; only an explicitly allowed non-production environment accepts a stand-in.
func TestStandInEvaluationsNeverCountForProduction(t *testing.T) {
	e := newEvalFx(t)
	for _, adapter := range []string{"stand-in", "", "adp-harness-v2", "scripted"} {
		d := e.evaluate(e.request(e.good(t, func(m map[string]any) { m["harness_adapter"] = adapter }), evalTree), "")
		if d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-STAND-IN") || d.SignedDecision != nil {
			t.Errorf("adapter %q: %s %v", adapter, d.Decision, d.Reasons)
		}
	}
	// the policy may allow stand-ins for a named environment, never for production; an unknown adapter is not covered by it
	dev := newEvalFx(t)
	dev.pol.Environments = append(dev.pol.Environments, "staging")
	dev.pol.Assurance.StandInEnvironments = []string{"staging"}
	if err := dev.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := dev.pol.ValidateProduction(); err == nil {
		t.Fatal("production must refuse a policy that lists stand-in environments")
	}
	standIn := func(m map[string]any) { scriptedEvaluation(m); m["harness_adapter"] = "stand-in" }
	req := dev.request(dev.good(t, standIn), evalTree)
	req.Environment = "staging"
	if d := dev.evaluate(req, ""); d.Decision != Allow {
		t.Errorf("a stand-in evaluation in the named staging environment: %s %v", d.Decision, d.Reasons)
	}
	req.Environment = "production"
	if d := dev.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-STAND-IN") {
		t.Errorf("the same stand-in evaluation for production: %s %v", d.Decision, d.Reasons)
	}
	bad := newEvalFx(t)
	bad.pol.Assurance.StandInEnvironments = []string{"production"}
	if bad.pol.Validate() == nil {
		t.Fatal("a stand-in environment named production must be refused")
	}
}
