package policy

import (
	"strings"
	"testing"
)

// policy.evaluation must pin the binaries an evaluation may start (interpreters included): no pin, a path instead of a name, a malformed or a repeated pin
// make the policy invalid.
func TestEvaluationPolicyMustPinTheExecutables(t *testing.T) {
	good := "sha256:" + strings.Repeat("e", 64)
	for name, pins := range map[string][]EvaluationExecutable{
		"none":                nil,
		"a path":              {{Name: "/bin/sh", SHA256: good}},
		"no name":             {{Name: "", SHA256: good}},
		"a bad digest":        {{Name: "sh", SHA256: "sha256:abc"}},
		"the same name twice": {{Name: "sh", SHA256: good}, {Name: "sh", SHA256: good}},
		"parent directory":    {{Name: "..", SHA256: good}},
	} {
		p := evalPolicy(t)
		p.Evaluation.Executables = pins
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "evaluation.executables") {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := evalPolicy(t)
	p.Evaluation.Executables = []EvaluationExecutable{{Name: "sh", SHA256: good}, {Name: "python3", SHA256: good}}
	if err := p.Validate(); err != nil {
		t.Fatalf("two pinned binaries: %v", err)
	}
}
