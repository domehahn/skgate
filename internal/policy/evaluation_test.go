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
	p.Evaluation = &EvaluationPolicy{Executables: []EvaluationExecutable{{Name: "sh", SHA256: "sha256:" + strings.Repeat("e", 64)}}, Environment: "assurance-eval", PinnedSpecs: []PinnedSpec{{SpecDigest: "sha256:" + strings.Repeat("a", 64), SuiteDigest: "sha256:" + strings.Repeat("b", 64)}},
		RunnerKeys: []string{"sha256:" + strings.Repeat("c", 64)}, Limits: EvaluationLimits{TimeoutSeconds: 60, MaxMemoryMB: 256, MaxPIDs: 64, MaxOutputBytes: 1 << 20, MaxCPUSeconds: 60, MaxExecutions: 16}}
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
	bad := "sha256:abc"
	for name, mut := range map[string]func(*Policy){
		"production environment": func(p *Policy) { p.Evaluation.Environment = "production" },
		"empty suffix":           func(p *Policy) { p.Evaluation.Environment = "assurance-" },
		"no pinned spec":         func(p *Policy) { p.Evaluation.PinnedSpecs = nil },
		"malformed spec digest":  func(p *Policy) { p.Evaluation.PinnedSpecs[0].SpecDigest = bad },
		"malformed suite digest": func(p *Policy) { p.Evaluation.PinnedSpecs[0].SuiteDigest = bad },
		"no runner key":          func(p *Policy) { p.Evaluation.RunnerKeys = nil },
		"malformed runner key":   func(p *Policy) { p.Evaluation.RunnerKeys = []string{bad} },
		"timeout zero":           func(p *Policy) { p.Evaluation.Limits.TimeoutSeconds = 0 },
		"timeout too long":       func(p *Policy) { p.Evaluation.Limits.TimeoutSeconds = 601 },
		"memory too large":       func(p *Policy) { p.Evaluation.Limits.MaxMemoryMB = 4097 },
		"pids missing":           func(p *Policy) { p.Evaluation.Limits.MaxPIDs = 0 },
		"output too large":       func(p *Policy) { p.Evaluation.Limits.MaxOutputBytes = 17 << 20 },
		"cpu missing":            func(p *Policy) { p.Evaluation.Limits.MaxCPUSeconds = 0 },
		"no execution budget":    func(p *Policy) { p.Evaluation.Limits.MaxExecutions = 0 },
		"budget too large":       func(p *Policy) { p.Evaluation.Limits.MaxExecutions = 257 },
		"ttl beyond an hour":     func(p *Policy) { p.Evaluation.TTLSeconds = 3601 },
		"negative ttl":           func(p *Policy) { p.Evaluation.TTLSeconds = -1 },
	} {
		p := evalPolicy(t)
		mut(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: policy accepted", name)
		}
	}
}

// evaluation.provider_model: enabled needs a hard budget (every value > 0); disabled or absent is valid; negative values are always refused.
func TestProviderModelPolicyValidation(t *testing.T) {
	for name, c := range map[string]struct {
		pm *ProviderModelPolicy
		ok bool
	}{
		"absent":               {nil, true},
		"disabled, no budget":  {&ProviderModelPolicy{}, true},
		"enabled with budget":  {&ProviderModelPolicy{Enabled: true, MaxRequests: 10, MaxInputTokens: 1000, MaxOutputTokens: 100}, true},
		"enabled, no budget":   {&ProviderModelPolicy{Enabled: true}, false},
		"enabled, no requests": {&ProviderModelPolicy{Enabled: true, MaxInputTokens: 1000, MaxOutputTokens: 100}, false},
		"enabled, no input":    {&ProviderModelPolicy{Enabled: true, MaxRequests: 10, MaxOutputTokens: 100}, false},
		"enabled, no output":   {&ProviderModelPolicy{Enabled: true, MaxRequests: 10, MaxInputTokens: 1000}, false},
		"enabled, negative":    {&ProviderModelPolicy{Enabled: true, MaxRequests: -1, MaxInputTokens: 1000, MaxOutputTokens: 100}, false},
		"disabled, negative":   {&ProviderModelPolicy{MaxOutputTokens: -5}, false},
	} {
		p := evalPolicy(t)
		p.Evaluation.ProviderModel = c.pm
		err := p.Validate()
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && p.Evaluation.ProviderModelEnabled() != (c.pm != nil && c.pm.Enabled) {
			t.Errorf("%s: ProviderModelEnabled", name)
		}
	}
	var none *EvaluationPolicy
	if none.ProviderModelEnabled() {
		t.Fatal("no evaluation policy never enables provider mode")
	}
}

func TestIsProductionEnvironment(t *testing.T) {
	for env, want := range map[string]bool{"production": true, "prod": true, " Production ": true, "PROD": true, "staging": false, "preprod": false, "": false} {
		if IsProductionEnvironment(env) != want {
			t.Errorf("%q", env)
		}
	}
}
