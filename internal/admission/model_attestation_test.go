package admission

import (
	"strings"
	"testing"
)

// Production rule of the model-call attestation contract (section 4): an adp-harness provider-model evaluation counts for a production gate only with a
// pinned driver, model calls attested by authorized keys for an authorized provider configuration, and an allowed runner key.

func binding(m map[string]any) map[string]any { return m["model_binding"].(map[string]any) }

// The positive production case: pinned driver, authorized provider entry, allowed attestation key, allowed runner. Admitted and signed, in an
// environment named production and on a --production server, with require_complete and require_evaluation in force.
func TestProductionAdmitsAttestedADPHarnessEvaluation(t *testing.T) {
	e := newEvalFx(t)
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Allow || d.SignedDecision == nil || d.EvaluationCheck != EvaluationExecuted {
		t.Fatalf("production environment: %s %v", d.Decision, d.Reasons)
	}
	e.pol.Environments = append(e.pol.Environments, "staging")
	req := e.request(e.good(t, nil), evalTree)
	req.Environment = "staging"
	if d := e.evaluateProduction(req); d.Decision != Allow || d.SignedDecision == nil {
		t.Fatalf("--production server: %s %v", d.Decision, d.Reasons)
	}
	if !e.pol.Assurance.RequireComplete || !e.pol.Assurance.RequireEvaluation {
		t.Fatal("fixture lost require_complete or require_evaluation")
	}
	// a second authorized provider entry does not disturb the match, and a second key id may be listed
	e.pol.Evaluation.ProviderModel.Attestation.KeyIDs = append(e.pol.Evaluation.ProviderModel.Attestation.KeyIDs, "sha256:"+strings.Repeat("9", 64))
	e.pol.Evaluation.ProviderModel.Attestation.Providers = append(e.pol.Evaluation.ProviderModel.Attestation.Providers, e.pol.Evaluation.ProviderModel.Attestation.Providers[0])
	e.pol.Evaluation.ProviderModel.Attestation.Providers[0].Host = "api.other.example"
	if err := e.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	if d := e.evaluateProduction(e.request(e.good(t, nil), evalTree)); d.Decision != Allow {
		t.Fatalf("second provider entry: %s %v", d.Decision, d.Reasons)
	}
}

// A mocked model API behind --provider-url yields model_mode provider but no attested calls, hence no model_binding: never production-admissible.
func TestProductionRefusesMockedProviderModel(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Environments = append(e.pol.Environments, "prod", "staging")
	mocked := e.good(t, func(m map[string]any) { delete(m, "model_binding") })
	for _, env := range []string{"production", "prod"} {
		req := e.request(mocked, evalTree)
		req.Environment = env
		if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-MODEL-UNATTESTED") || d.SignedDecision != nil || d.RuntimePolicy != nil {
			t.Errorf("mocked provider for %s: %s %v", env, d.Decision, d.Reasons)
		}
	}
	req := e.request(mocked, evalTree)
	req.Environment = "staging"
	if d := e.evaluateProduction(req); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-MODEL-UNATTESTED") || d.SignedDecision != nil {
		t.Errorf("mocked provider on a --production server: %s %v", d.Decision, d.Reasons)
	}
	// the record of a mocked API has no pinned driver either and may come from any runner: every violated rule is reported
	all := e.good(t, func(m map[string]any) {
		delete(m, "model_binding")
		m["driver_digest"], m["runner_key_id"] = "", "sha256:"+strings.Repeat("4", 64)
	})
	d := e.evaluate(e.request(all, evalTree), "")
	for _, c := range []string{"SKGATE-EVALUATION-DRIVER-NOT-PINNED", "SKGATE-EVALUATION-MODEL-UNATTESTED", "SKGATE-EVALUATION-RUNNER-NOT-ALLOWED"} {
		if d.Decision != Deny || !hasCode(d, c) {
			t.Errorf("mocked provider, no driver, other runner: missing %s: %s %v", c, d.Decision, d.Reasons)
		}
	}
	// a policy without any evaluation block authorizes nothing: fail closed
	e.pol.Evaluation = nil
	d = e.evaluate(e.request(e.good(t, nil), evalTree), "")
	for _, c := range []string{"SKGATE-EVALUATION-DRIVER-NOT-PINNED", "SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED", "SKGATE-EVALUATION-RUNNER-NOT-ALLOWED"} {
		if d.Decision != Deny || !hasCode(d, c) || d.SignedDecision != nil {
			t.Errorf("no evaluation policy: missing %s: %s %v", c, d.Decision, d.Reasons)
		}
	}
}

func TestProductionRefusesUnpinnedDriver(t *testing.T) {
	e := newEvalFx(t)
	for name, mut := range map[string]func(map[string]any){
		"other driver": func(m map[string]any) { m["driver_digest"] = "sha256:" + strings.Repeat("a", 64) },
		"no driver":    func(m map[string]any) { m["driver_digest"] = "" },
		"absent":       func(m map[string]any) { delete(m, "driver_digest") },
	} {
		if d := e.evaluateProduction(e.request(e.good(t, mut), evalTree)); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-DRIVER-NOT-PINNED") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	e.pol.Evaluation.ADPHarness = nil
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-DRIVER-NOT-PINNED") {
		t.Errorf("policy pins no driver: %s %v", d.Decision, d.Reasons)
	}
}

func TestProductionRefusesUnattestedModelCalls(t *testing.T) {
	e := newEvalFx(t)
	for name, mut := range map[string]func(map[string]any){
		"no binding":           func(m map[string]any) { delete(m, "model_binding") },
		"zero calls":           func(m map[string]any) { binding(m)["calls"] = 0 },
		"no attestation keys":  func(m map[string]any) { binding(m)["attestation_key_ids"] = []any{} },
		"null attestation key": func(m map[string]any) { delete(binding(m), "attestation_key_ids") },
	} {
		d := e.evaluate(e.request(e.good(t, mut), evalTree), "")
		if d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-MODEL-UNATTESTED") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
		if hasCode(d, "SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED") {
			t.Errorf("%s: an unattested evaluation is not also judged for its provider: %v", name, d.Reasons)
		}
	}
}

func TestProductionRefusesUnauthorizedProvider(t *testing.T) {
	e := newEvalFx(t)
	for name, mut := range map[string]func(map[string]any){
		"attestation key not listed": func(m map[string]any) {
			binding(m)["attestation_key_ids"] = []any{"sha256:" + strings.Repeat("0", 64), evalAttestKey}
		},
		"other provider":        func(m map[string]any) { binding(m)["provider"] = "openai" },
		"other host":            func(m map[string]any) { binding(m)["host"] = "mock.provider.internal" },
		"other project":         func(m map[string]any) { binding(m)["project"] = "99999999-2222-4333-8444-555555555555" },
		"no project":            func(m map[string]any) { binding(m)["project"] = "" },
		"other model ref":       func(m map[string]any) { binding(m)["model_ref"] = "scaleway/other" },
		"other registry digest": func(m map[string]any) { binding(m)["registry_digest"] = strings.Repeat("1", 64) },
	} {
		if d := e.evaluateProduction(e.request(e.good(t, mut), evalTree)); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
	// the fields must match ONE entry: host of one entry and model ref of another do not combine
	a := e.pol.Evaluation.ProviderModel.Attestation
	second := a.Providers[0]
	second.Host, second.ModelRefs = "api.other.example", []string{"scaleway/other"}
	a.Providers[0].ModelRefs = []string{"scaleway/mistral-small-v2"}
	a.Providers = append(a.Providers, second)
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED") {
		t.Errorf("fields spread over two entries: %s %v", d.Decision, d.Reasons)
	}
	e.pol.Evaluation = evalPolicyBlock()
	e.pol.Evaluation.ProviderModel.Attestation = nil
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED") {
		t.Errorf("policy without attestation: %s %v", d.Decision, d.Reasons)
	}
	e.pol.Evaluation.ProviderModel = nil
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED") {
		t.Errorf("policy without provider_model: %s %v", d.Decision, d.Reasons)
	}
}

func TestProductionRefusesRunnerNotAllowed(t *testing.T) {
	e := newEvalFx(t)
	for name, mut := range map[string]func(map[string]any){
		"other runner": func(m map[string]any) { m["runner_key_id"] = "sha256:" + strings.Repeat("6", 64) },
		"no runner":    func(m map[string]any) { m["runner_key_id"] = "" },
	} {
		if d := e.evaluateProduction(e.request(e.good(t, mut), evalTree)); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-RUNNER-NOT-ALLOWED") || d.SignedDecision != nil {
			t.Errorf("%s: %s %v", name, d.Decision, d.Reasons)
		}
	}
}

// The attestation rules add to the outcome rules, they never replace them: an attested evaluation that failed or is incomplete still denies, and
// incomplete evidence still denies.
func TestAttestationDoesNotRelaxOutcomeOrCompleteness(t *testing.T) {
	e := newEvalFx(t)
	if d := e.evaluateProduction(e.request(e.good(t, func(m map[string]any) { m["passed"] = false }), evalTree)); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-FAILED") {
		t.Errorf("attested but failed: %s %v", d.Decision, d.Reasons)
	}
	if d := e.evaluateProduction(e.request(e.good(t, func(m map[string]any) { m["coverage_sufficient"] = false }), evalTree)); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-INCOMPLETE") {
		t.Errorf("attested but incomplete: %s %v", d.Decision, d.Reasons)
	}
	inc := e.request(e.good(t, nil), evalTree)
	inc.Evidence.SecurityEvidence = nil
	if d := e.evaluateProduction(inc); d.Decision != Deny {
		t.Errorf("attested evaluation without signed evidence: %s %v", d.Decision, d.Reasons)
	}
}

// Outside production nothing changes: an adp-harness provider evaluation without binding, without a pinned driver, from an unlisted runner, under a
// policy without any evaluation block, counts as before.
func TestNonProductionIgnoresModelAttestationRules(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Environments = append(e.pol.Environments, "staging")
	loose := e.good(t, func(m map[string]any) {
		delete(m, "model_binding")
		m["driver_digest"], m["runner_key_id"] = "", "sha256:"+strings.Repeat("4", 64)
	})
	req := e.request(loose, evalTree)
	req.Environment = "staging"
	if d := e.evaluate(req, ""); d.Decision != Allow || d.EvaluationCheck != EvaluationExecuted {
		t.Fatalf("staging, unattested: %s %v", d.Decision, d.Reasons)
	}
	e.pol.Evaluation = nil
	if d := e.evaluate(req, ""); d.Decision != Allow {
		t.Fatalf("staging, no evaluation policy: %s %v", d.Decision, d.Reasons)
	}
	// and the outcome rules still apply there
	req = e.request(e.good(t, func(m map[string]any) { delete(m, "model_binding"); m["passed"] = false }), evalTree)
	req.Environment = "staging"
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-FAILED") {
		t.Fatalf("staging, failed: %s %v", d.Decision, d.Reasons)
	}
}

// A model_binding that skeval's verifier cannot have produced is a malformed payload, wherever it is presented.
func TestMalformedModelBindingIsRefused(t *testing.T) {
	e := newEvalFx(t)
	e.pol.Environments = append(e.pol.Environments, "staging")
	for name, mut := range map[string]func(map[string]any){
		"binding without provider mode": func(m map[string]any) {
			scriptedEvaluation(m)
			m["model_binding"] = verifiedEvaluation(subj, evalTree, t0)["model_binding"]
		},
		"other kind":               func(m map[string]any) { binding(m)["kind"] = "model-call" },
		"negative calls":           func(m map[string]any) { binding(m)["calls"] = -1 },
		"registry digest prefixed": func(m map[string]any) { binding(m)["registry_digest"] = "sha256:" + evalRegistry },
		"attestations digest bare": func(m map[string]any) { binding(m)["attestations_digest"] = strings.Repeat("c", 64) },
		"key id malformed":         func(m map[string]any) { binding(m)["attestation_key_ids"] = []any{"key-1"} },
		"key ids unsorted": func(m map[string]any) {
			binding(m)["attestation_key_ids"] = []any{"sha256:" + strings.Repeat("f", 64), "sha256:" + strings.Repeat("a", 64)}
		},
		"key ids duplicate":     func(m map[string]any) { binding(m)["attestation_key_ids"] = []any{evalAttestKey, evalAttestKey} },
		"unknown member":        func(m map[string]any) { binding(m)["trusted"] = true },
		"driver digest bare":    func(m map[string]any) { m["driver_digest"] = strings.Repeat("d", 64) },
		"binding not an object": func(m map[string]any) { m["model_binding"] = "adp-model-call" },
	} {
		for _, env := range []string{"production", "staging"} {
			req := e.request(e.good(t, mut), evalTree)
			req.Environment = env
			if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PAYLOAD-INVALID") {
				t.Errorf("%s (%s): %s %v", name, env, d.Decision, d.Reasons)
			}
		}
	}
}
