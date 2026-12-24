package admission

import (
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/policy"
)

// Fail closed behind ValidateProduction: a production evaluator that holds a policy weaker than the production baseline (an embedding that never
// called ValidateProduction) denies every request with the baseline rule id and signs nothing, even for evidence it would otherwise ALLOW. A
// non-production evaluator under the same policy is unaffected by the baseline.
func TestProductionEvaluatorDeniesUnderAPolicyBelowTheBaseline(t *testing.T) {
	control := newEvalFx(t)
	if d := control.evaluateProduction(control.request(control.good(t, nil), evalTree)); d.Decision != Allow || d.SignedDecision == nil {
		t.Fatalf("positive control: the baseline policy admits on --production: %s %v", d.Decision, d.Reasons)
	}
	for name, c := range map[string]struct {
		rule   string
		weaken func(*policy.Policy)
	}{
		"risk ceiling critical":  {policy.RuleBaselineRisk, func(p *policy.Policy) { p.Risk.Maximum = "critical" }},
		"deny list emptied":      {policy.RuleBaselineDeny, func(p *policy.Policy) { p.Capabilities.Deny = nil }},
		"network allowed":        {policy.RuleBaselineNetwork, func(p *policy.Policy) { p.Runtime.AllowNetwork = true }},
		"approval list emptied":  {policy.RuleBaselineApproval, func(p *policy.Policy) { p.Capabilities.ApprovalRequired = nil }},
		"external_api not gated": {policy.RuleBaselineApproval, func(p *policy.Policy) { p.Capabilities.ApprovalRequired = []string{"filesystem_write"} }},
		"secret access not denied": {policy.RuleBaselineDeny, func(p *policy.Policy) {
			p.Capabilities.Deny = []string{"arbitrary_shell", "unrestricted_network"}
		}},
	} {
		e := newEvalFx(t)
		e.pol.Capabilities.Deny = append([]string(nil), e.pol.Capabilities.Deny...)
		e.pol.Capabilities.ApprovalRequired = append([]string(nil), e.pol.Capabilities.ApprovalRequired...)
		c.weaken(&e.pol)
		d := e.evaluateProduction(e.request(e.good(t, nil), evalTree))
		if d.Decision != Deny || !hasCode(d, c.rule) || d.SignedDecision != nil || d.SignedDecisionV11 != nil || d.RuntimePolicy != nil {
			t.Errorf("%s: --production must deny with %s and sign nothing: %s %v", name, c.rule, d.Decision, d.Reasons)
		}
		nonProd := New(e.pol).WithSigner(e.signer)
		nonProd.Now = func() time.Time { return t0.Add(time.Minute) }
		if d := nonProd.EvaluateAs(e.request(e.good(t, nil), evalTree), ""); hasCode(d, c.rule) {
			t.Errorf("%s: a non-production evaluator does not apply the production baseline: %v", name, d.Reasons)
		}
	}
}
