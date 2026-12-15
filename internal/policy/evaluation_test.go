package policy

import (
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/testutil"
)

func evalPolicy(t *testing.T) Policy {
	t.Helper()
	p, k := basePolicy(t)
	_, v := testutil.KeyFor(t, "verifier", attestation.PurposeEvaluationVerifier)
	p.Signatures.TrustedKeys = []attestation.TrustedKey{k, v}
	p.Assurance.RequireEvaluation = true
	p.Evaluation = &EvaluationPolicy{Environment: "assurance-eval", MaxTimeoutSeconds: 60, MaxOutputBytes: 1 << 20,
		Executables: map[string]ExecutablePin{"dash": {Path: "/usr/bin/dash", SHA256: "sha256:" + strings.Repeat("a", 64)}}}
	return p
}

func TestEvaluationVerifierIsAKnownPurposeAndValidPolicyLoads(t *testing.T) {
	if !attestation.ValidPurpose(attestation.PurposeEvaluationVerifier) || attestation.PurposeEvaluationVerifier != "evaluation-verifier" {
		t.Fatal("evaluation-verifier is not a valid purpose")
	}
	if err := evalPolicy(t).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluationVerifierKeyIsSeparateFromEveryOtherPurpose(t *testing.T) {
	p := evalPolicy(t)
	ev := p.Signatures.TrustedKeys[0]
	for _, other := range []string{attestation.PurposeEvidenceProvider, attestation.PurposeBuilder, attestation.PurposeApprover} {
		dup := p.Signatures.TrustedKeys[1] // verifier
		dup.ID, dup.Purpose, dup.PublicKeyPEM = "dup-"+other, other, ev.PublicKeyPEM
		q := p
		q.Signatures.TrustedKeys = []attestation.TrustedKey{ev, p.Signatures.TrustedKeys[1], dup}
		if err := q.Validate(); err == nil || !strings.Contains(err.Error(), "one purpose only") {
			t.Errorf("evidence key material also listed as %s: %v", other, err)
		}
	}
	// the verifier's material listed as a second purpose
	v := p.Signatures.TrustedKeys[1]
	as := v
	as.ID, as.Purpose = "verifier-as-evidence", attestation.PurposeEvidenceProvider
	p.Signatures.TrustedKeys = []attestation.TrustedKey{ev, v, as}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "one purpose only") {
		t.Fatalf("the evaluation-verifier key material under a second purpose: %v", err)
	}
	// ... and as an approver
	p.Capabilities.ApproverKeys = []attestation.TrustedKey{{ID: "verifier-as-approver", Algorithm: v.Algorithm, PublicKeyPEM: v.PublicKeyPEM}}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "one purpose only") {
		t.Fatalf("the evaluation-verifier key material as an approver: %v", err)
	}
}

func TestRequireEvaluationNeedsAVerifierKey(t *testing.T) {
	p := evalPolicy(t)
	p.Signatures.TrustedKeys = p.Signatures.TrustedKeys[:1]
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), attestation.PurposeEvaluationVerifier) {
		t.Fatalf("require_evaluation without an evaluation-verifier key: %v", err)
	}
}

func TestAssuranceEnvironmentsAreNeverAdmissionEnvironments(t *testing.T) {
	p := evalPolicy(t)
	p.Environments = []string{"production", "assurance-eval"}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "evaluation-only") {
		t.Fatalf("an assurance-* admission environment: %v", err)
	}
}

func TestEvaluationPolicyValidation(t *testing.T) {
	for name, mut := range map[string]func(*Policy){
		"production environment": func(p *Policy) { p.Evaluation.Environment = "production" },
		"empty suffix":           func(p *Policy) { p.Evaluation.Environment = "assurance-" },
		"no executables":         func(p *Policy) { p.Evaluation.Executables = nil },
		"unpinned executable":    func(p *Policy) { p.Evaluation.Executables["dash"] = ExecutablePin{Path: "/usr/bin/dash"} },
		"relative path": func(p *Policy) {
			p.Evaluation.Executables["dash"] = ExecutablePin{Path: "dash", SHA256: "sha256:" + strings.Repeat("a", 64)}
		},
		"path with ..": func(p *Policy) {
			p.Evaluation.Executables["dash"] = ExecutablePin{Path: "/usr/../bin/dash", SHA256: "sha256:" + strings.Repeat("a", 64)}
		},
		"command with a path": func(p *Policy) { p.Evaluation.Executables["/usr/bin/dash"] = p.Evaluation.Executables["dash"] },
		"timeout zero":        func(p *Policy) { p.Evaluation.MaxTimeoutSeconds = 0 },
		"timeout too long":    func(p *Policy) { p.Evaluation.MaxTimeoutSeconds = 601 },
		"output zero":         func(p *Policy) { p.Evaluation.MaxOutputBytes = 0 },
		"output too large":    func(p *Policy) { p.Evaluation.MaxOutputBytes = 17 << 20 },
		"ttl beyond an hour":  func(p *Policy) { p.Evaluation.TTLSeconds = 3601 },
		"negative ttl":        func(p *Policy) { p.Evaluation.TTLSeconds = -1 },
	} {
		p := evalPolicy(t)
		mut(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: policy accepted", name)
		}
	}
}
