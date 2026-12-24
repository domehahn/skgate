package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/testutil"
)

var baselineRules = []string{RuleBaselineRisk, RuleBaselineDeny, RuleBaselineNetwork, RuleBaselineApproval}

// The production baseline itself, and anything stricter, is accepted.
func TestProductionAcceptsTheBaselineAndStricterPolicies(t *testing.T) {
	for name, tighten := range map[string]func(*Policy){
		"exactly the baseline":          func(p *Policy) { p.Risk.Maximum = ProductionMaximumRisk },
		"a lower risk ceiling":          func(p *Policy) { p.Risk.Maximum = "low" },
		"ceiling written in upper case": func(p *Policy) { p.Risk.Maximum = "MEDIUM" },
		"more denied capabilities":      func(p *Policy) { p.Capabilities.Deny = append(p.Capabilities.Deny, "filesystem_read") },
		"approval capabilities denied outright": func(p *Policy) {
			p.Capabilities.Deny = append(p.Capabilities.Deny, ProductionApprovalCapabilities()...)
			p.Capabilities.ApprovalRequired = nil
		},
		"more approval-required capabilities": func(p *Policy) {
			p.Capabilities.ApprovalRequired = append(p.Capabilities.ApprovalRequired, "filesystem_read")
		},
		"review verdicts always denied":           func(p *Policy) { p.Assurance.ReviewRequiresApproval = false },
		"review verdicts approvable by approvers": func(p *Policy) { p.Assurance.ReviewRequiresApproval = true },
	} {
		p := productionReady(t)
		tighten(&p)
		if err := p.ValidateProduction(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if v := p.ProductionBaselineViolations(); len(v) != 0 {
			t.Errorf("%s: %v", name, v)
		}
	}
}

// Each downgrade on its own: production refuses the policy and names exactly its rule id and field. The same policy stays valid outside
// production (the baseline is a production rule, not a schema rule).
func TestProductionRefusesEachDowngradeBelowTheBaseline(t *testing.T) {
	type c struct {
		rule, field, names string
		weaken             func(*Policy)
	}
	without := func(l []string, drop string) []string {
		return slices.DeleteFunc(append([]string(nil), l...), func(s string) bool { return s == drop })
	}
	cases := map[string]c{
		"risk ceiling high":     {RuleBaselineRisk, "risk.maximum", "risk.maximum=high", func(p *Policy) { p.Risk.Maximum = "high" }},
		"risk ceiling critical": {RuleBaselineRisk, "risk.maximum", "risk.maximum=critical", func(p *Policy) { p.Risk.Maximum = "critical" }},
		"empty deny list":       {RuleBaselineDeny, "capabilities.deny", "arbitrary_shell, unrestricted_network, unrestricted_secret_access", func(p *Policy) { p.Capabilities.Deny = nil }},
		"network allowed":       {RuleBaselineNetwork, "runtime.allow_network", "runtime.allow_network=true", func(p *Policy) { p.Runtime.AllowNetwork = true }},
		"empty approval list":   {RuleBaselineApproval, "capabilities.approval_required", "external_api, filesystem_write", func(p *Policy) { p.Capabilities.ApprovalRequired = nil }},
		"deny list in another case": {RuleBaselineDeny, "capabilities.deny", "arbitrary_shell", func(p *Policy) {
			p.Capabilities.Deny = append(without(p.Capabilities.Deny, "arbitrary_shell"), "ARBITRARY_SHELL")
		}},
		"approval moved to allow-list": {RuleBaselineApproval, "capabilities.approval_required", "filesystem_write", func(p *Policy) {
			p.Capabilities.ApprovalRequired = without(p.Capabilities.ApprovalRequired, "filesystem_write")
		}},
	}
	for _, d := range ProductionDeniedCapabilities() {
		cases["deny list without "+d] = c{RuleBaselineDeny, "capabilities.deny", d, func(p *Policy) { p.Capabilities.Deny = without(p.Capabilities.Deny, d) }}
	}
	for _, a := range ProductionApprovalCapabilities() {
		cases["approval list without "+a] = c{RuleBaselineApproval, "capabilities.approval_required", a, func(p *Policy) { p.Capabilities.ApprovalRequired = without(p.Capabilities.ApprovalRequired, a) }}
	}
	for name, tc := range cases {
		p := productionReady(t)
		tc.weaken(&p)
		err := p.ValidateProduction()
		if err == nil || !strings.Contains(err.Error(), tc.rule) || !strings.Contains(err.Error(), tc.names) {
			t.Errorf("%s: production must refuse with %s naming %q: %v", name, tc.rule, tc.names, err)
			continue
		}
		for _, other := range baselineRules {
			if other != tc.rule && strings.Contains(err.Error(), other) {
				t.Errorf("%s: also names %s: %v", name, other, err)
			}
		}
		v := p.ProductionBaselineViolations()
		if len(v) != 1 || v[0].Rule != tc.rule || v[0].Field != tc.field {
			t.Errorf("%s: violations %+v", name, v)
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s: still a valid NON-production policy: %v", name, err)
		}
	}
}

// Every downgrade at once: every rule id is named in one refusal, after the assurance invariants (which are still checked first).
func TestProductionNamesEveryBaselineViolation(t *testing.T) {
	p := productionReady(t)
	p.Risk.Maximum, p.Runtime.AllowNetwork = "critical", true
	p.Capabilities.Deny, p.Capabilities.ApprovalRequired = nil, nil
	err := p.ValidateProduction()
	for _, r := range baselineRules {
		if err == nil || !strings.Contains(err.Error(), r) {
			t.Errorf("%s not named: %v", r, err)
		}
	}
	if len(p.ProductionBaselineViolations()) != len(baselineRules) {
		t.Errorf("%+v", p.ProductionBaselineViolations())
	}
	p.Assurance.RequireEvaluation = false
	if err := p.ValidateProduction(); err == nil || !strings.Contains(err.Error(), "assurance.require_evaluation=true") {
		t.Errorf("the invariants are still enforced: %v", err)
	}
}

func TestRiskRankOrdersLevelsAndRanksUnknownAboveCritical(t *testing.T) {
	if !(RiskRank("low") < RiskRank("medium") && RiskRank("medium") < RiskRank("high") && RiskRank("high") < RiskRank("critical")) {
		t.Fatal("order")
	}
	for _, s := range []string{"", "none", "very-high"} {
		if RiskRank(s) <= RiskRank("critical") {
			t.Errorf("%q must rank above critical", s)
		}
	}
	if RiskRank(" Medium ") != RiskRank("medium") {
		t.Error("case and space")
	}
}

// The JSON fixtures of other packages (testutil.ProductionCapabilities) describe exactly this baseline.
func TestTestutilProductionCapabilitiesAreTheBaseline(t *testing.T) {
	if !slices.Equal(testutil.ProductionDenied, ProductionDeniedCapabilities()) || !slices.Equal(testutil.ProductionApproval, ProductionApprovalCapabilities()) {
		t.Fatalf("testutil %v %v, policy %v %v", testutil.ProductionDenied, testutil.ProductionApproval, ProductionDeniedCapabilities(), ProductionApprovalCapabilities())
	}
}

// The baseline lists are returned as copies: a caller cannot widen production for everybody by editing them.
func TestBaselineListsAreCopies(t *testing.T) {
	ProductionDeniedCapabilities()[0] = "x"
	ProductionApprovalCapabilities()[0] = "x"
	if ProductionDeniedCapabilities()[0] == "x" || ProductionApprovalCapabilities()[0] == "x" {
		t.Fatal("shared slice")
	}
}
