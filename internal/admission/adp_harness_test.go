package admission

import (
	"testing"
	"time"
)

// evaluateProduction runs the evaluator as `skgate serve --production` does.
func (e evalFx) evaluateProduction(req EvaluationRequest) Decision {
	ev := New(e.pol).WithSigner(e.signer).WithProduction(true)
	ev.Now = func() time.Time { return t0.Add(time.Minute) }
	return ev.EvaluateAs(req, "")
}

// A production admission accepts an evaluation by the ADP agent harness with a real provider model, in an environment named production and on a
// --production server alike.
func TestProductionAcceptsADPHarnessWithProviderModel(t *testing.T) {
	e := newEvalFx(t)
	d := e.evaluate(e.request(e.good(t, nil), evalTree), "")
	if d.Decision != Allow || d.EvaluationCheck != EvaluationExecuted || d.SignedDecision == nil {
		t.Fatalf("production environment: %s %v", d.Decision, d.Reasons)
	}
	if d := e.evaluateProduction(e.request(e.good(t, nil), evalTree)); d.Decision != Allow {
		t.Fatalf("--production: %s %v", d.Decision, d.Reasons)
	}
	if !e.pol.Assurance.RequireComplete || !e.pol.Assurance.RequireEvaluation {
		t.Fatal("fixture lost require_complete or require_evaluation")
	}
}

// Purely scripted no longer counts for production: an environment named production/prod, or any environment of a --production server, refuses it with
// SKGATE-EVALUATION-SCRIPTED-ONLY, whatever its model mode and however good its result. Nothing is signed.
func TestProductionRefusesScriptedOnlyEvaluation(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Environments = append(e.pol.Environments, "prod", "staging")
	for _, mode := range []string{"scripted", "provider"} {
		ve := e.good(t, func(m map[string]any) { scriptedEvaluation(m); m["model_mode"] = mode })
		for _, env := range []string{"production", "prod"} {
			req := e.request(ve, evalTree)
			req.Environment = env
			if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SCRIPTED-ONLY") || d.SignedDecision != nil {
				t.Errorf("scripted (%s) for %s: %s %v", mode, env, d.Decision, d.Reasons)
			}
		}
		// a --production server applies the production rule to every environment it serves
		req := e.request(ve, evalTree)
		req.Environment = "staging"
		if d := e.evaluateProduction(req); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SCRIPTED-ONLY") || d.SignedDecision != nil {
			t.Errorf("scripted (%s) for staging on a --production server: %s %v", mode, d.Decision, d.Reasons)
		}
	}
}

// Outside production a scripted evaluation still counts (documented in docs/EVALUATION_ISSUER.md), and its outcome still decides.
func TestNonProductionStillAcceptsScriptedEvaluation(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Environments = append(e.pol.Environments, "staging")
	req := e.request(e.good(t, scriptedEvaluation), evalTree)
	req.Environment = "staging"
	if d := e.evaluate(req, ""); d.Decision != Allow || d.EvaluationCheck != EvaluationExecuted {
		t.Fatalf("scripted in staging: %s %v", d.Decision, d.Reasons)
	}
	req = e.request(e.good(t, func(m map[string]any) { scriptedEvaluation(m); m["passed"] = false }), evalTree)
	req.Environment = "staging"
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-FAILED") {
		t.Fatalf("failed scripted in staging: %s %v", d.Decision, d.Reasons)
	}
}

// adp-harness counts only with a real provider model: model_mode scripted (or anything else) is refused, in production and outside it.
func TestADPHarnessWithoutProviderModelIsRefused(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Environments = append(e.pol.Environments, "staging")
	for _, mode := range []string{"scripted", "", "stub"} {
		ve := e.good(t, func(m map[string]any) { m["model_mode"] = mode; delete(m, "model_binding") })
		for _, env := range []string{"production", "staging"} {
			req := e.request(ve, evalTree)
			req.Environment = env
			if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PROVIDER-MODEL-REQUIRED") || d.SignedDecision != nil {
				t.Errorf("adp-harness, model_mode %q, %s: %s %v", mode, env, d.Decision, d.Reasons)
			}
		}
	}
}

// The adp-harness adapter does not lower anything else: an incomplete or failed agent evaluation, incomplete evidence, or a missing evaluation deny.
func TestADPHarnessDoesNotRelaxProductionRequirements(t *testing.T) {
	e := newEvalFx(t)
	for name, c := range map[string]struct {
		mut  func(map[string]any)
		code string
	}{
		"failed":         {func(m map[string]any) { m["passed"] = false }, "SKGATE-EVALUATION-FAILED"},
		"incomplete":     {func(m map[string]any) { m["coverage_sufficient"] = false }, "SKGATE-EVALUATION-INCOMPLETE"},
		"not all run":    {func(m map[string]any) { m["executed_all_required"], m["passed"] = false, false }, "SKGATE-EVALUATION-INCOMPLETE"},
		"stand-in label": {func(m map[string]any) { m["harness_adapter"] = "stand-in" }, "SKGATE-EVALUATION-STAND-IN"},
	} {
		if d := e.evaluateProduction(e.request(e.good(t, c.mut), evalTree)); d.Decision != Deny || !hasCode(d, c.code) {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	if d := e.evaluateProduction(e.request(nil, evalTree)); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-MISSING") {
		t.Errorf("missing: %s %v", d.Decision, d.Reasons)
	}
	req := e.request(e.good(t, nil), evalTree)
	req.Evidence.SecurityEvidence = nil
	if d := e.evaluateProduction(req); d.Decision != Deny {
		t.Errorf("no signed evidence: %s %v", d.Decision, d.Reasons)
	}
}
