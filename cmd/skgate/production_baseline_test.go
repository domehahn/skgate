package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil/transitstub"
)

// `serve --production` and `evaluate --production` refuse a policy weaker than the production baseline before any key is used (fail closed), naming
// the rule id; the same policy still works without --production. Positive control: the baseline policy of newProdSetup is admitted by
// `evaluate --production` (signed ALLOW).
func TestProductionCommandsRefuseAPolicyBelowTheBaseline(t *testing.T) {
	s := newProdSetup(t)
	t.Setenv("SKGATE_API_TOKEN", "admin-token-0123456789-abcdef")
	ts := transitstub.New()
	defer ts.Close()
	ts.AddKey("skgate-decision", nil)
	t.Setenv("SKGATE_TRANSIT_TOKEN", ts.Token)
	evaluate := func(pol, state, out string, prod bool) error {
		args := []string{"evaluate", "--policy", pol, "--input", s.input, "--data-dir", filepath.Join(s.dir, state), "--decision-key-transit", ts.URL, "--gate-id", "g", "--output", out}
		if prod {
			args = append(args, "--production")
		}
		return run(append(args, s.trustArgs(state+".json")...))
	}
	ok := filepath.Join(s.dir, "ok.json")
	if err := evaluate(s.policy, "ok", ok, true); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	var d admission.Decision
	raw, _ := os.ReadFile(ok)
	if json.Unmarshal(raw, &d) != nil || d.Decision != admission.Allow || d.SignedDecisionV11 == nil {
		t.Fatalf("positive control: %s %v", d.Decision, d.Reasons)
	}
	base, _ := os.ReadFile(s.policy)
	for name, c := range map[string]struct {
		rule   string
		weaken func(m map[string]any)
	}{
		"risk.maximum=critical":          {policy.RuleBaselineRisk, func(m map[string]any) { m["risk"] = map[string]any{"maximum": "critical"} }},
		"risk.maximum=high":              {policy.RuleBaselineRisk, func(m map[string]any) { m["risk"] = map[string]any{"maximum": "high"} }},
		"capabilities.deny=[]":           {policy.RuleBaselineDeny, func(m map[string]any) { m["capabilities"].(map[string]any)["deny"] = []string{} }},
		"runtime.allow_network=true":     {policy.RuleBaselineNetwork, func(m map[string]any) { m["runtime"].(map[string]any)["allow_network"] = true }},
		"capabilities.approval_required": {policy.RuleBaselineApproval, func(m map[string]any) { m["capabilities"].(map[string]any)["approval_required"] = []string{} }},
	} {
		var m map[string]any
		if err := json.Unmarshal(base, &m); err != nil {
			t.Fatal(err)
		}
		c.weaken(m)
		b, _ := json.Marshal(m)
		slug := strings.NewReplacer(".", "-", "=", "-", "[", "", "]", "").Replace(name)
		pol := filepath.Join(s.dir, slug+".json")
		if err := os.WriteFile(pol, b, 0o600); err != nil {
			t.Fatal(err)
		}
		signs := ts.Signs.Load()
		err := run(append([]string{"serve", "--production", "--policy", pol, "--data-dir", filepath.Join(s.dir, "srv-"+slug), "--addr", "127.0.0.1:0", "--gate-id", "g",
			"--decision-key-transit", ts.URL}, s.trustArgs("srv-"+slug+".json")...))
		if err == nil || !strings.Contains(err.Error(), c.rule) {
			t.Errorf("%s: serve --production must refuse with %s: %v", name, c.rule, err)
		}
		if err := evaluate(pol, "ev-"+slug, filepath.Join(s.dir, "ev-"+slug+".out"), true); err == nil || !strings.Contains(err.Error(), c.rule) {
			t.Errorf("%s: evaluate --production must refuse with %s: %v", name, c.rule, err)
		}
		if ts.Signs.Load() != signs {
			t.Errorf("%s: a refused production command used the decision key", name)
		}
		if err := evaluate(pol, "np-"+slug, filepath.Join(s.dir, "np-"+slug+".out"), false); err != nil {
			t.Errorf("%s: without --production the policy still loads: %v", name, err)
		}
	}
}
