package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func kindPolicy(t *testing.T, kinds ...string) Policy {
	t.Helper()
	p, _ := basePolicy(t)
	if err := p.Validate(); err != nil {
		t.Fatalf("base policy: %v", err)
	}
	p.ArtifactKinds = kinds
	return p
}

// Without artifact_kinds a policy admits skills only: a hook is explicit, never a default.
func TestPolicyAdmitsSkillsOnlyByDefault(t *testing.T) {
	p := kindPolicy(t)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if !p.AdmitsKind(KindSkill) || p.AdmitsKind(KindHook) || p.AdmitsKind("") || p.AdmitsKind("plugin") {
		t.Fatal("default kinds")
	}
	// the member is omitted when unset, so the digest of every existing policy is unchanged
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "artifact_kinds") {
		t.Fatalf("an unset artifact_kinds is serialized: %s", b)
	}
	h := kindPolicy(t, KindHook)
	if h.AdmitsKind(KindSkill) || !h.AdmitsKind(KindHook) {
		t.Fatal("a hook-only policy")
	}
	both := kindPolicy(t, KindSkill, KindHook)
	if !both.AdmitsKind(KindSkill) || !both.AdmitsKind(KindHook) || both.AdmitsKind("plugin") {
		t.Fatal("both kinds")
	}
}

func TestPolicyRefusesUnknownOrRepeatedKinds(t *testing.T) {
	for _, kinds := range [][]string{{"plugin"}, {""}, {"Hook"}, {KindSkill, KindSkill}, {KindHook, KindSkill, KindHook}, {KindSkill, "mcp"}} {
		if err := kindPolicy(t, kinds...).Validate(); err == nil || !strings.Contains(err.Error(), "artifact_kinds") {
			t.Errorf("%v: %v", kinds, err)
		}
	}
	if err := kindPolicy(t, KindSkill, KindHook).Validate(); err != nil {
		t.Fatal(err)
	}
}

// Listing the hook kind relaxes nothing: the production invariants and the baseline are the same policy rules.
func TestAdmittingHooksDoesNotChangeTheProductionRules(t *testing.T) {
	a, b := kindPolicy(t), kindPolicy(t, KindSkill, KindHook)
	ma, mb := a.MissingProductionInvariants(), b.MissingProductionInvariants()
	if len(ma) == 0 || strings.Join(ma, ",") != strings.Join(mb, ",") {
		t.Fatalf("missing invariants differ: %v / %v", ma, mb)
	}
	va, vb := a.ProductionBaselineViolations(), b.ProductionBaselineViolations()
	if len(va) == 0 || len(va) != len(vb) {
		t.Fatalf("baseline violations differ: %v / %v", va, vb)
	}
	if err := b.ValidateProduction(); err == nil {
		t.Fatal("a policy below the production rules was accepted because it admits hooks")
	}
}
