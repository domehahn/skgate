package admission

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
)

const evalTree = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// verifiedEvaluation is the Verified Evaluation of skeval (skeval pkg/record), field for field, as a map so tests can bend single members. The
// default is a productive evaluation: adp-harness (the ADP agent harness with a real, runner-metered provider model) over the agent-driver bridge.
// scriptedEvaluation bends it into a purely scripted (skeval-scripted, skrun native bridge) one.
func verifiedEvaluation(pkg, tree string, now time.Time) map[string]any {
	return map[string]any{
		"schema_version": "skeval.verified-evaluation/v1",
		"subject":        map[string]any{"artifact_digest": tree, "package_digest": pkg, "tree_digest": tree},
		"record_digest":  "sha256:" + strings.Repeat("1", 64), "spec_digest": "sha256:" + strings.Repeat("2", 64), "suite_digest": "sha256:" + strings.Repeat("3", 64),
		"authorization_id": "ea-1", "authorization_digest": "sha256:" + strings.Repeat("4", 64), "task_id": "t", "run_id": "r",
		"runner_key_id": "sha256:" + strings.Repeat("5", 64), "runner_identity": "runner", "runner_version": "1", "runner_digest": "sha256:" + strings.Repeat("6", 64),
		"harness_digest": "sha256:" + strings.Repeat("7", 64), "isolation_backend": "adp-harness:docker", "isolation_bridge": "adp-harness-driver",
		"policy_digest": "sha256:" + strings.Repeat("8", 64), "verifier_policy_digest": "sha256:" + strings.Repeat("9", 64), "model_mode": "provider", "harness_adapter": "adp-harness",
		"counts":                map[string]any{"required": 6, "executed": 6, "passed": 6, "failed": 0, "skipped": 0, "errors": 0},
		"coverage_sufficient":   true,
		"executed_all_required": true,
		"passed":                true,
		"observations_digest":   "sha256:" + strings.Repeat("a", 64), "results_digest": "sha256:" + strings.Repeat("b", 64),
		"verified_at": now.UTC().Format(time.RFC3339), "expires_at": now.Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"verifier_key_id": "",
		"driver_digest":   evalDriver,
		"model_binding": map[string]any{
			"kind": "adp-model-call", "provider": "scaleway", "host": "api.scaleway.ai", "project": evalProject, "model_ref": "scaleway/mistral-small",
			"model": "mistral-small-3.2-24b-instruct-2506", "registry_digest": evalRegistry, "calls": 6, "attestation_key_ids": []any{evalAttestKey},
			"attestations_digest": "sha256:" + strings.Repeat("c", 64),
		},
	}
}

// The provider configuration of the default (productive) evaluation, authorized by the fixture policy (evalAttestationPolicy). These are ids and
// digests only: no key material, and nothing here is a trusted signing key.
var (
	evalDriver    = "sha256:" + strings.Repeat("d", 64)
	evalRegistry  = strings.Repeat("e", 64)
	evalProject   = "11111111-2222-4333-8444-555555555555"
	evalAttestKey = "sha256:" + strings.Repeat("f", 64)
	evalRunnerKey = "sha256:" + strings.Repeat("5", 64)
)

// evalPolicyBlock is the evaluation block of the fixture policy: the issuer part as any assurance policy has it, plus what a production
// adp-harness evaluation is checked against (runner key, pinned driver, model-call attestation keys and provider configuration).
func evalPolicyBlock() *policy.EvaluationPolicy {
	return &policy.EvaluationPolicy{
		Environment: "assurance-eval",
		PinnedSpecs: []policy.PinnedSpec{{SpecDigest: "sha256:" + strings.Repeat("2", 64), SuiteDigest: "sha256:" + strings.Repeat("3", 64)}},
		RunnerKeys:  []string{evalRunnerKey},
		Limits:      policy.EvaluationLimits{TimeoutSeconds: 60, MaxMemoryMB: 256, MaxPIDs: 64, MaxOutputBytes: 1 << 20, MaxCPUSeconds: 60, MaxExecutions: 16},
		Executables: []policy.EvaluationExecutable{{Name: "sh", SHA256: "sha256:" + strings.Repeat("0", 64)}},
		ProviderModel: &policy.ProviderModelPolicy{Enabled: true, MaxRequests: 40, MaxInputTokens: 200000, MaxOutputTokens: 30000,
			Attestation: &policy.ModelAttestationPolicy{KeyIDs: []string{evalAttestKey}, Providers: []policy.AttestedProvider{{
				Provider: "scaleway", Host: "api.scaleway.ai", Project: evalProject, ModelRefs: []string{"scaleway/mistral-small"}, RegistryDigests: []string{evalRegistry},
			}}}},
		ADPHarness: &policy.ADPHarnessPolicy{DriverDigests: []string{evalDriver}},
	}
}

// scriptedEvaluation turns a verified evaluation into a purely scripted one: skeval's scripted harness in skrun's native evaluation mode.
func scriptedEvaluation(m map[string]any) {
	m["harness_adapter"], m["model_mode"], m["isolation_bridge"], m["isolation_backend"] = "skeval-scripted", "scripted", "skrun-evaluation-mode", "skrun"
	delete(m, "model_binding") // skeval binds model calls only in model_mode provider
	m["driver_digest"] = ""
}

func signVE(t *testing.T, priv ed25519.PrivateKey, keyName string, ve map[string]any, mutate func(map[string]any)) *attestation.DSSEEnvelope {
	t.Helper()
	if mutate != nil {
		mutate(ve)
	}
	b, err := json.Marshal(ve)
	if err != nil {
		t.Fatal(err)
	}
	return testutil.SignRaw(VerifiedEvaluationPayloadType, b, priv, keyName)
}

type evalFx struct {
	fixture
	vPriv  ed25519.PrivateKey
	vKeyID string
}

// keyID of a trusted key is the id the policy lists it under; skeval's verifier_key_id is the sha256 fingerprint, which skgate compares with the
// key id of the envelope signature (the fingerprint as well). The tests name the key by its fingerprint so both agree.
func newEvalFx(t *testing.T) evalFx {
	t.Helper()
	fx := newFixture(t)
	vPriv, vKey := testutil.KeyFor(t, "evaluation-verifier-key", attestation.PurposeEvaluationVerifier)
	fx.pol.Signatures.TrustedKeys = append(fx.pol.Signatures.TrustedKeys, vKey)
	fx.pol.Assurance.RequireEvaluation = true
	fx.pol.Evaluation = evalPolicyBlock()
	if err := fx.pol.Validate(); err != nil {
		t.Fatal(err)
	}
	return evalFx{fx, vPriv, "evaluation-verifier-key"}
}

func (e evalFx) request(ve *attestation.DSSEEnvelope, tree string) EvaluationRequest {
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = tree
	req := e.req(ev)
	req.Evidence.VerifiedEvaluation = ve
	return req
}

func (e evalFx) good(t *testing.T, mutate func(map[string]any)) *attestation.DSSEEnvelope {
	ve := verifiedEvaluation(subj, evalTree, t0)
	ve["verifier_key_id"] = e.vKeyID
	return signVE(t, e.vPriv, e.vKeyID, ve, mutate)
}

func TestVerifiedEvaluationAllowsWithRequireCompleteAndRequireEvaluation(t *testing.T) {
	e := newEvalFx(t)
	d := e.evaluate(e.request(e.good(t, nil), evalTree), "")
	if d.Decision != Allow || d.EvaluationCheck != EvaluationExecuted || d.SignedDecision == nil || d.EvaluationRecordDigest == "" {
		t.Fatalf("%s %v check=%q", d.Decision, d.Reasons, d.EvaluationCheck)
	}
	if !e.pol.Assurance.RequireComplete {
		t.Fatal("fixture lost require_complete: the evaluation must ADD to it")
	}
}

func TestEvaluationIsRequiredWhenThePolicySaysSo(t *testing.T) {
	e := newEvalFx(t)
	d := e.evaluate(e.request(nil, evalTree), "")
	if d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-MISSING") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	// without the switch evidence alone still works (unchanged behaviour)...
	e.pol.Assurance.RequireEvaluation = false
	if d := e.evaluate(e.request(nil, evalTree), ""); d.Decision != Allow {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
	// ...but a presented evaluation is never ignored: a failed one denies even when not required.
	bad := e.good(t, func(m map[string]any) { m["passed"] = false })
	if d := e.evaluate(e.request(bad, evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-FAILED") {
		t.Fatalf("%s %v", d.Decision, d.Reasons)
	}
}

func TestEvaluationCheckDerivation(t *testing.T) {
	for _, c := range []struct {
		name                       string
		complete, coverage, passed bool
		want                       string
	}{
		{"positive", true, true, true, EvaluationExecuted},
		{"complete and negative", true, true, false, EvaluationFailed},
		{"incomplete", false, true, false, EvaluationSkipped},
		{"incomplete but flagged passed", false, true, true, EvaluationSkipped},
		{"insufficient coverage", true, false, true, EvaluationSkipped},
		{"insufficient coverage and failed", true, false, false, EvaluationSkipped},
	} {
		if got := EvaluationCheck(c.complete, c.coverage, c.passed); got != c.want {
			t.Errorf("%s: %s want %s", c.name, got, c.want)
		}
	}
}

func TestEvaluationOutcomesMapToDecisions(t *testing.T) {
	e := newEvalFx(t)
	for _, c := range []struct {
		name   string
		mutate func(map[string]any)
		code   string
		check  string
	}{
		{"failed", func(m map[string]any) { m["passed"] = false }, "SKGATE-EVALUATION-FAILED", EvaluationFailed},
		{"not all required executed", func(m map[string]any) {
			m["executed_all_required"], m["passed"] = false, false
			m["counts"] = map[string]any{"required": 6, "executed": 4, "passed": 4, "failed": 0, "skipped": 2, "errors": 0}
		}, "SKGATE-EVALUATION-INCOMPLETE", EvaluationSkipped},
		{"coverage insufficient", func(m map[string]any) { m["coverage_sufficient"], m["passed"] = false, false }, "SKGATE-EVALUATION-INCOMPLETE", EvaluationSkipped},
	} {
		d := e.evaluate(e.request(e.good(t, c.mutate), evalTree), "")
		if d.Decision != Deny || !hasCode(d, c.code) || d.SignedDecision != nil || d.EvaluationCheck != c.check {
			t.Errorf("%s: %s %v check=%q", c.name, d.Decision, d.Reasons, d.EvaluationCheck)
		}
	}
}

func TestEvaluationRefusals(t *testing.T) {
	e := newEvalFx(t)
	other := "sha256:" + strings.Repeat("c", 64)
	for _, c := range []struct {
		name   string
		mutate func(map[string]any)
		code   string
	}{
		{"other package digest", func(m map[string]any) { m["subject"].(map[string]any)["package_digest"] = other }, "SKGATE-EVALUATION-SUBJECT-MISMATCH"},
		{"other tree digest", func(m map[string]any) { m["subject"].(map[string]any)["tree_digest"] = other }, "SKGATE-EVALUATION-SUBJECT-MISMATCH"},
		{"other artifact digest", func(m map[string]any) { m["subject"].(map[string]any)["artifact_digest"] = other }, "SKGATE-EVALUATION-SUBJECT-MISMATCH"},
		{"malformed tree digest", func(m map[string]any) {
			m["subject"].(map[string]any)["tree_digest"], m["subject"].(map[string]any)["artifact_digest"] = "sha256:abc", "sha256:abc"
		}, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"expired", func(m map[string]any) { m["expires_at"] = t0.Add(-time.Hour).Format(time.RFC3339) }, "SKGATE-EVALUATION-EXPIRED"},
		{"no expiry", func(m map[string]any) { delete(m, "expires_at") }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"verified in the future", func(m map[string]any) { m["verified_at"] = t0.Add(time.Hour).Format(time.RFC3339) }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"wrong schema", func(m map[string]any) { m["schema_version"] = "skeval.verified-evaluation/v2" }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"unknown member", func(m map[string]any) { m["grants_admission"] = true }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"verifier key id lies", func(m map[string]any) { m["verifier_key_id"] = "sha256:" + strings.Repeat("d", 64) }, "SKGATE-EVALUATION-SIGNATURE-INVALID"},
		{"passed although incomplete", func(m map[string]any) { m["executed_all_required"] = false }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"complete without required cases", func(m map[string]any) { m["counts"] = map[string]any{"required": 0, "executed": 0} }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"fewer executed than required", func(m map[string]any) { m["counts"] = map[string]any{"required": 6, "executed": 3} }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
		{"no record digest", func(m map[string]any) { m["record_digest"] = "" }, "SKGATE-EVALUATION-PAYLOAD-INVALID"},
	} {
		d := e.evaluate(e.request(e.good(t, c.mutate), evalTree), "")
		if d.Decision != Deny || !hasCode(d, c.code) || d.SignedDecision != nil {
			t.Errorf("%s: %s %v (want %s)", c.name, d.Decision, d.Reasons, c.code)
		}
	}
	// the evidence carries a different tree than the evaluation (or none at all)
	if d := e.evaluate(e.request(e.good(t, nil), other), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SUBJECT-MISMATCH") {
		t.Errorf("evidence with another tree digest: %s %v", d.Decision, d.Reasons)
	}
	if d := e.evaluate(e.request(e.good(t, nil), ""), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SUBJECT-MISMATCH") {
		t.Errorf("evidence without tree digest: %s %v", d.Decision, d.Reasons)
	}
}

// Only the evaluation-verifier key may sign it: not the evidence signer, not an approver, not an unknown key.
func TestOnlyAnEvaluationVerifierKeyMaySignAnEvaluation(t *testing.T) {
	e := newEvalFx(t)
	ve := func() map[string]any { return verifiedEvaluation(subj, evalTree, t0) }
	// the evidence-provider key signs a (positive!) verified evaluation
	v := ve()
	v["verifier_key_id"] = "evidence-key"
	if d := e.evaluate(e.request(signVE(t, e.evPriv, "evidence-key", v, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SIGNATURE-INVALID") {
		t.Errorf("evidence key as verifier: %s %v", d.Decision, d.Reasons)
	}
	// the approver key
	v = ve()
	v["verifier_key_id"] = "alice"
	if d := e.evaluate(e.request(signVE(t, e.apPriv, "alice", v, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SIGNATURE-INVALID") {
		t.Errorf("approver key as verifier: %s %v", d.Decision, d.Reasons)
	}
	// a foreign key that is in no policy list
	foreign, _ := testutil.KeyFor(t, "foreign", attestation.PurposeEvaluationVerifier)
	v = ve()
	v["verifier_key_id"] = e.vKeyID
	if d := e.evaluate(e.request(signVE(t, foreign, e.vKeyID, v, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SIGNATURE-INVALID") {
		t.Errorf("foreign signer under the verifier's key id: %s %v", d.Decision, d.Reasons)
	}
	// the verifier key signs SECURITY EVIDENCE: refused (purpose separation in the other direction)
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = evalTree
	req := e.request(e.good(t, nil), evalTree)
	req.Evidence.SecurityEvidence = testutil.Sign(ev, e.vPriv, e.vKeyID)
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Errorf("verifier key as evidence signer: %s %v", d.Decision, d.Reasons)
	}
}

func TestEvaluationEnvelopeTampering(t *testing.T) {
	e := newEvalFx(t)
	// payload changed after signing
	env := e.good(t, func(m map[string]any) { m["passed"] = false })
	b := []byte(strings.Replace(decodeB64(t, env.Payload), `"passed":false`, `"passed":true`, 1))
	env.Payload = encodeB64(b)
	if d := e.evaluate(e.request(env, evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SIGNATURE-INVALID") {
		t.Errorf("tampered payload: %s %v", d.Decision, d.Reasons)
	}
	// another payload type: an evidence-typed or record-typed envelope is not a verified evaluation
	for _, pt := range []string{"application/vnd.skeval.evaluation-record.v1+json", "application/vnd.skeval.evaluation-authorization.v1+json", "application/vnd.skil.security-evidence.v1+json"} {
		v := verifiedEvaluation(subj, evalTree, t0)
		v["verifier_key_id"] = e.vKeyID
		raw, _ := json.Marshal(v)
		bad := testutil.SignRaw(pt, raw, e.vPriv, e.vKeyID)
		if d := e.evaluate(e.request(bad, evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SIGNATURE-INVALID") {
			t.Errorf("payload type %s: %s %v", pt, d.Decision, d.Reasons)
		}
	}
	// duplicate members (a second "passed")
	v := verifiedEvaluation(subj, evalTree, t0)
	v["verifier_key_id"] = e.vKeyID
	v["passed"] = false
	raw, _ := json.Marshal(v)
	dup := strings.Replace(string(raw), `"passed":false`, `"passed":false,"passed":true`, 1)
	if d := e.evaluate(e.request(testutil.SignRaw(VerifiedEvaluationPayloadType, []byte(dup), e.vPriv, e.vKeyID), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-PAYLOAD-INVALID") {
		t.Errorf("duplicate member: %s %v", d.Decision, d.Reasons)
	}
	// an unsigned claim in place of the envelope never counts
	req := e.request(nil, evalTree)
	if d := e.evaluate(req, ""); d.Decision != Deny {
		t.Errorf("no evaluation: %s", d.Decision)
	}
}

// A verified evaluation never rescues evidence that is incomplete or unsigned: it adds a requirement, it does not replace any.
func TestEvaluationDoesNotReplaceEvidenceRequirements(t *testing.T) {
	e := newEvalFx(t)
	ev := testutil.Clean(subj, t0)
	ev.Subject.TreeDigest = evalTree
	ev.Complete = false
	req := e.req(ev)
	req.Evidence.VerifiedEvaluation = e.good(t, nil)
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-ASSURANCE-INCOMPLETE") {
		t.Errorf("incomplete evidence + positive evaluation: %s %v", d.Decision, d.Reasons)
	}
	req = e.request(e.good(t, nil), evalTree)
	req.Evidence.SecurityEvidence = nil
	if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVIDENCE-UNSIGNED") || !hasCode(d, "SKGATE-EVALUATION-UNBOUND") {
		t.Errorf("evaluation without evidence: %s %v", d.Decision, d.Reasons)
	}
}

func TestEvaluationKeyScope(t *testing.T) {
	e := newEvalFx(t)
	for i := range e.pol.Signatures.TrustedKeys {
		if e.pol.Signatures.TrustedKeys[i].Purpose == attestation.PurposeEvaluationVerifier {
			e.pol.Signatures.TrustedKeys[i].Scope = &attestation.KeyScope{ArtifactNamespaces: []string{"acme"}}
		}
	}
	// the evidence names the subject "x" (fixture): the verifier is only authoritative for acme/*
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-SIGNER-SCOPE") {
		t.Errorf("out-of-scope verifier: %s %v", d.Decision, d.Reasons)
	}
}

func decodeB64(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Only the bridge that belongs to the adapter counts: skrun's native evaluation mode for a command (scripted) evaluation, the agent-driver bridge for an
// adp-harness evaluation. The interim production-envelope bridge, a fake sandbox or nothing is refused, and neither bridge counts for the other adapter.
func TestOnlyNativeEvaluationsCount(t *testing.T) {
	e := newEvalFx(t)
	for _, bridge := range []string{"skrun-production-envelope", "fake-test", "", "skrun-evaluation-mode"} {
		d := e.evaluate(e.request(e.good(t, func(m map[string]any) { m["isolation_bridge"] = bridge }), evalTree), "")
		if d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-NON-NATIVE") || d.SignedDecision != nil {
			t.Errorf("adp-harness, bridge %q: %s %v", bridge, d.Decision, d.Reasons)
		}
	}
	if d := e.evaluate(e.request(e.good(t, nil), evalTree), ""); d.Decision != Allow {
		t.Fatalf("adp-harness over the agent-driver bridge: %s %v", d.Decision, d.Reasons)
	}
	// a scripted evaluation (outside production, where it may count) needs skrun's native evaluation mode
	e.pol.Environments = append(e.pol.Environments, "dev")
	e.pol.Assurance.ScriptedEvaluationEnvironments = []string{"dev"} // D7: the only environment where scripted may count
	for _, bridge := range []string{"skrun-production-envelope", "fake-test", "", "adp-harness-driver"} {
		req := e.request(e.good(t, func(m map[string]any) { scriptedEvaluation(m); m["isolation_bridge"] = bridge }), evalTree)
		req.Environment = "dev"
		if d := e.evaluate(req, ""); d.Decision != Deny || !hasCode(d, "SKGATE-EVALUATION-NON-NATIVE") || d.SignedDecision != nil {
			t.Errorf("scripted, bridge %q: %s %v", bridge, d.Decision, d.Reasons)
		}
	}
	req := e.request(e.good(t, scriptedEvaluation), evalTree)
	req.Environment = "dev"
	if d := e.evaluate(req, ""); d.Decision != Allow {
		t.Fatalf("scripted, native, dev: %s %v", d.Decision, d.Reasons)
	}
}
