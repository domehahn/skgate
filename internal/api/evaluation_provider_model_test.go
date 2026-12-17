package api

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
)

func providerEnabled(p *policy.Policy) {
	p.Evaluation.ProviderModel = &policy.ProviderModelPolicy{Enabled: true, MaxRequests: 40, MaxInputTokens: 200000, MaxOutputTokens: 30000}
}

func providerReq() map[string]any { m := evalReq(); m["model"] = "provider"; return m }

// rawCapabilities returns the capabilities object of a signed authorization exactly as the bytes say (member names as skeval's evalauth decodes them).
func rawCapabilities(t *testing.T, raw json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Capabilities map[string]json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p.Capabilities
}

// With policy.evaluation.provider_model enabled, a provider request yields twin authorizations with model "provider" and the policy's hard budget under
// capabilities.model_budget {max_requests, max_input_tokens, max_output_tokens} (skeval pkg/evalauth).
func TestProviderModelAuthorizationCarriesThePolicyBudget(t *testing.T) {
	f := newEvalFixture(t, providerEnabled)
	code, out, raw := f.issue(evalIssuerTok, providerReq())
	if code != 200 {
		t.Fatalf("issue: %d %v", code, raw)
	}
	for _, a := range []json.RawMessage{out.RunnerAuthorization, out.SkrunAuthorization} {
		p := f.open(t, a)
		c := p.Capabilities
		if c.Model != "provider" || c.ModelBudget == nil || *c.ModelBudget != (evalModelBudget{MaxRequests: 40, MaxInputTokens: 200000, MaxOutputTokens: 30000}) {
			t.Fatalf("model/budget: %+v %+v", c.Model, c.ModelBudget)
		}
		if c.Network != "none" || len(c.Secrets) != 0 || c.ProductionData || c.HostCredentials || c.DockerSocket || p.Grants != (evalGrants{}) {
			t.Fatalf("provider mode widened another capability: %+v", p)
		}
		var budget map[string]int
		if err := json.Unmarshal(rawCapabilities(t, a)["model_budget"], &budget); err != nil || len(budget) != 3 ||
			budget["max_requests"] != 40 || budget["max_input_tokens"] != 200000 || budget["max_output_tokens"] != 30000 {
			t.Fatalf("model_budget members: %v %v", budget, err)
		}
	}
}

// Without policy enablement a provider request is refused (403 SKGATE-EVALUATION-PROVIDER-MODEL-NOT-ENABLED); an unknown model is a 400.
func TestProviderModelRefusedWithoutPolicy(t *testing.T) {
	for name, mutate := range map[string]func(*policy.Policy){
		"no provider_model": nil,
		"disabled": func(p *policy.Policy) {
			p.Evaluation.ProviderModel = &policy.ProviderModelPolicy{MaxRequests: 1, MaxInputTokens: 1, MaxOutputTokens: 1}
		},
	} {
		f := newEvalFixture(t, mutate)
		code, _, raw := f.issue(evalIssuerTok, providerReq())
		got, _ := raw["error"].(map[string]any)
		if code != 403 || got == nil || got["code"] != "SKGATE-EVALUATION-PROVIDER-MODEL-NOT-ENABLED" {
			t.Errorf("%s: %d %v", name, code, raw)
		}
	}
	f := newEvalFixture(t, providerEnabled)
	for _, m := range []string{"real", "Provider", "stub"} {
		body := evalReq()
		body["model"] = m
		code, _, raw := f.issue(evalIssuerTok, body)
		got, _ := raw["error"].(map[string]any)
		if code != 400 || got == nil || got["code"] != "SKGATE-EVALUATION-INVALID" {
			t.Errorf("model %q: %d %v", m, code, raw)
		}
	}
}

// Scripted issuance is unchanged: absent or "scripted" model gives model "scripted" and no model_budget member at all, also when provider mode is enabled.
func TestScriptedIssuanceUnchanged(t *testing.T) {
	f := newEvalFixture(t, providerEnabled)
	for i, m := range []any{nil, "scripted"} {
		body := evalReq()
		body["run_id"] = []string{"run-a", "run-b"}[i]
		if m != nil {
			body["model"] = m
		}
		code, out, raw := f.issue(evalIssuerTok, body)
		if code != 200 {
			t.Fatalf("issue: %d %v", code, raw)
		}
		p := f.open(t, out.RunnerAuthorization)
		if p.Capabilities.Model != "scripted" || p.Capabilities.ModelBudget != nil {
			t.Fatalf("model %v: %+v", m, p.Capabilities)
		}
		if _, present := rawCapabilities(t, out.RunnerAuthorization)["model_budget"]; present {
			t.Fatal("a scripted authorization must not carry model_budget (skeval refuses it)")
		}
	}
	// the fingerprint of a scripted request is unchanged by the model member: "scripted" repeats the absent-model request of the same run
	_, first, _ := f.issue(evalIssuerTok, evalReq())
	body := evalReq()
	body["model"] = "scripted"
	if code, again, raw := f.issue(evalIssuerTok, body); code != 200 || !again.Existing || again.AuthorizationID != first.AuthorizationID {
		t.Fatalf("explicit scripted repeat: %d %v", code, raw)
	}
}

// The model is part of the run's one issuance: a provider request for a run that already has a scripted authorization (or the reverse) is a 409.
func TestModelIsBoundIntoTheRunIssuance(t *testing.T) {
	f := newEvalFixture(t, providerEnabled)
	if code, _, raw := f.issue(evalIssuerTok, evalReq()); code != 200 {
		t.Fatalf("scripted: %d %v", code, raw)
	}
	if code, _, raw := f.issue(evalIssuerTok, providerReq()); code != 409 {
		t.Fatalf("provider for the same run: %d %v", code, raw)
	}
	body := providerReq()
	body["run_id"] = "eval-run-2"
	if code, _, raw := f.issue(evalIssuerTok, body); code != 200 {
		t.Fatalf("provider: %d %v", code, raw)
	}
	body["model"] = "scripted"
	if code, _, raw := f.issue(evalIssuerTok, body); code != 409 {
		t.Fatalf("scripted for the provider run: %d %v", code, raw)
	}
}
