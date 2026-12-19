package admission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/digest"
	"github.com/domehahn/skgate/internal/policy"
)

// VerifiedEvaluationPayloadType is the DSSE payloadType of skeval's Verified Evaluation (skeval docs/EVALUATION_RECORD.md, section 6). It is the
// ONLY form in which an evaluation result is accepted: not an Evaluation Record, not an Evaluation Authorization, not a claim in the request.
const VerifiedEvaluationPayloadType = "application/vnd.skeval.verified-evaluation.v1+json"

const verifiedEvaluationSchema = "skeval.verified-evaluation/v1"

// NativeEvaluationBridge is the isolation bridge of skrun's native evaluation mode (`skrun exec --evaluation`), the only one that counts for a command
// (skeval-scripted or stand-in) evaluation.
const NativeEvaluationBridge = "skrun-evaluation-mode"

// ADPHarnessBridge is the isolation bridge of an adp-harness evaluation (skeval record.BridgeADPHarness): the agent cases are executed by the pinned
// agent driver, not through skrun. It is the only bridge that counts for an adp-harness evaluation and it counts for nothing else.
const ADPHarnessBridge = "adp-harness-driver"

// Harness adapters of a verified evaluation (skeval record Model.Adapter, repeated as harness_adapter).
//
//   - adp-harness: the cases were executed by the ADP agent harness with a REAL model (model_mode "provider", runner-metered). It is the adapter a
//     production evaluation rests on, and it is accepted only with model_mode "provider" and the bridge adp-harness-driver.
//   - skeval-scripted: skeval's deterministic tool-call harness around the skill's real code in the real sandbox. No agent or model decides anything;
//     a purely scripted evaluation is accepted only in the explicitly configured "dev" environment of a non-production server (decision D7;
//     SKGATE-EVALUATION-SCRIPTED-ONLY everywhere else, staging included).
//   - stand-in: accepted only for the environments policy.assurance.stand_in_environments names (never production). Unknown adapters are treated alike.
const (
	ScriptedHarnessAdapter = "skeval-scripted"
	ADPHarnessAdapter      = "adp-harness"
	StandInHarnessAdapter  = "stand-in"
	ProviderModelMode      = "provider"
)

// Outcomes of the derived `evaluation` check (the vocabulary of skil's evidence checks).
const (
	EvaluationExecuted = "executed" // every required case ran, coverage sufficient, passed
	EvaluationFailed   = "failed"   // complete, but did not pass: complete AND negative
	EvaluationSkipped  = "skipped"  // incomplete (not every required case executed, or coverage insufficient)
)

// VerifiedEvaluation mirrors the fields of skeval's record.VerifiedEvaluation that skgate consumes. Unknown and duplicate members are refused.
type VerifiedEvaluation struct {
	SchemaVersion string `json:"schema_version"`
	Subject       struct {
		ArtifactDigest string `json:"artifact_digest"`
		PackageDigest  string `json:"package_digest"`
		TreeDigest     string `json:"tree_digest"`
	} `json:"subject"`
	RecordDigest        string `json:"record_digest"`
	SpecDigest          string `json:"spec_digest"`
	SuiteDigest         string `json:"suite_digest"`
	AuthorizationID     string `json:"authorization_id"`
	AuthorizationDigest string `json:"authorization_digest"`
	TaskID              string `json:"task_id"`
	RunID               string `json:"run_id"`
	RunnerKeyID         string `json:"runner_key_id"`
	RunnerIdentity      string `json:"runner_identity"`
	RunnerVersion       string `json:"runner_version"`
	RunnerDigest        string `json:"runner_digest"`
	HarnessDigest       string `json:"harness_digest"`
	IsolationBackend    string `json:"isolation_backend"`
	IsolationBridge     string `json:"isolation_bridge"`
	PolicyDigest        string `json:"policy_digest"`
	VerifierPolicy      string `json:"verifier_policy_digest"`
	ModelMode           string `json:"model_mode"`
	HarnessAdapter      string `json:"harness_adapter"`
	Counts              struct {
		Required int `json:"required"`
		Executed int `json:"executed"`
		Passed   int `json:"passed"`
		Failed   int `json:"failed"`
		Skipped  int `json:"skipped"`
		Errors   int `json:"errors"`
	} `json:"counts"`
	CoverageSufficient  bool   `json:"coverage_sufficient"`
	ExecutedAllRequired bool   `json:"executed_all_required"`
	Passed              bool   `json:"passed"`
	ObservationsDigest  string `json:"observations_digest"`
	ResultsDigest       string `json:"results_digest"`
	VerifiedAt          string `json:"verified_at"`
	ExpiresAt           string `json:"expires_at"`
	VerifierKeyID       string `json:"verifier_key_id"`
	// DriverDigest is the record's pinned agent driver digest (sha256:<hex>), "" when none (skeval model-call attestation contract, section 3).
	DriverDigest string `json:"driver_digest"`
	// ModelBinding binds a provider-model evaluation to the provider configuration whose service attested every model call. Absent when the record
	// has no binding (scripted, stand-in, or a provider-mode record without attested calls, e.g. a mocked model API).
	ModelBinding *ModelBinding `json:"model_binding,omitempty"`
}

// ModelCallKind is the only model_binding kind: every model call was attested by the ADP provider service (payload kind "adp-model-call").
const ModelCallKind = "adp-model-call"

// ModelBinding is the summary of the attested model calls that skeval's verifier checked (every attestation verified against its trust roots of
// purpose model-provider-attestation, payload fields equal to these, nonces derived from the authorization, call count and token sums equal to
// the record's model usage). skgate decides whether the provider configuration and the attestation keys are the ones the policy authorizes.
type ModelBinding struct {
	Kind              string   `json:"kind"`
	Provider          string   `json:"provider"`
	Host              string   `json:"host"`
	Project           string   `json:"project"`
	ModelRef          string   `json:"model_ref"`
	Model             string   `json:"model"`
	RegistryDigest    string   `json:"registry_digest"`
	Calls             int      `json:"calls"`
	AttestationKeyIDs []string `json:"attestation_key_ids"`
	// AttestationsDigest is sha256 over the canonical JSON array of the attestation envelopes in seq order.
	AttestationsDigest string `json:"attestations_digest"`
}

// validate refuses a binding that skeval's verifier cannot have produced. Whether the binding is AUTHORIZED is the evaluator's decision, not this.
func (b *ModelBinding) validate() error {
	switch {
	case b.Kind != ModelCallKind:
		return fmt.Errorf("model_binding.kind must be %q, it is %q", ModelCallKind, b.Kind)
	case b.Calls < 0:
		return errors.New("model_binding.calls must not be negative")
	case !hex64.MatchString(b.RegistryDigest):
		return errors.New("model_binding.registry_digest must be 64 lowercase hex")
	case digest.ValidateSHA256(b.AttestationsDigest) != nil:
		return errors.New("model_binding.attestations_digest must be sha256:<64 hex>")
	}
	for i, id := range b.AttestationKeyIDs {
		if digest.ValidateSHA256(id) != nil {
			return fmt.Errorf("model_binding.attestation_key_ids[%d] is not a key id sha256:<64 hex>", i)
		}
		if i > 0 && b.AttestationKeyIDs[i-1] >= id {
			return errors.New("model_binding.attestation_key_ids must be sorted and unique")
		}
	}
	return nil
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// EvaluationResult is what skgate derives from a verified evaluation.
type EvaluationResult struct {
	// Check is the derived `evaluation` check outcome: executed, failed or skipped.
	Check           string
	RecordDigest    string
	SpecDigest      string
	SuiteDigest     string
	AuthorizationID string
	Bridge          string
	HarnessAdapter  string
	ModelMode       string
	Backend         string
	SignerKeyID     string
	// RunnerKeyID, DriverDigest and ModelBinding are what the production rule for adp-harness provider-model evaluations compares with the policy
	// (evaluation.runner_keys, evaluation.adp_harness.driver_digests, evaluation.provider_model.attestation).
	RunnerKeyID  string
	DriverDigest string
	ModelBinding *ModelBinding
}

// EvaluationCheck is the one place that maps a (signed, verified) Verified Evaluation to the check outcome. `executed` requires all three of
// executed_all_required, coverage_sufficient and passed; an incomplete run is `skipped` whatever else it says; a complete run that did not pass
// is `failed` (complete and negative, never positive).
func EvaluationCheck(executedAllRequired, coverageSufficient, passed bool) string {
	switch {
	case !executedAllRequired || !coverageSufficient:
		return EvaluationSkipped
	case !passed:
		return EvaluationFailed
	default:
		return EvaluationExecuted
	}
}

// DeriveEvaluation verifies a Verified Evaluation against the policy's evaluation-verifier keys and derives the `evaluation` check. packageDigest
// is the requested subject digest and treeDigest the signed subject.tree_digest of the security evidence (required: an evaluation is only about the
// tree that skrun would run). It returns a deny code for every way this fails closed.
func DeriveEvaluation(v *attestation.Verifier, env attestation.DSSEEnvelope, p policy.Policy, packageDigest, treeDigest, subjectName, environment, tenant string, now time.Time) (EvaluationResult, string, error) {
	use := attestation.KeyUse{Purpose: attestation.PurposeEvaluationVerifier, Environment: environment, Tenant: tenant}
	// One verifier key suffices (threshold 1): the threshold of signatures.threshold governs evidence keys, not this purpose.
	res, err := v.VerifyDSSEFor(env, p.Signatures.TrustedKeys, use, VerifiedEvaluationPayloadType, 1, now)
	if err != nil {
		return EvaluationResult{}, "SKGATE-EVALUATION-SIGNATURE-INVALID", err
	}
	use.SubjectName = subjectName
	if !attestation.PermitsSubject(p.Signatures.TrustedKeys, res.KeyID, use) {
		return EvaluationResult{}, "SKGATE-EVALUATION-SIGNER-SCOPE", fmt.Errorf("the evaluation verifier is not authorised for artifact %q (key scope artifact_namespaces)", subjectName)
	}
	if err := attestation.RejectDuplicateKeys(res.Payload); err != nil {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", err
	}
	var ev VerifiedEvaluation
	dec := json.NewDecoder(bytes.NewReader(res.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", err
	}
	if dec.More() {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("trailing data after the verified evaluation")
	}
	if ev.SchemaVersion != verifiedEvaluationSchema {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", fmt.Errorf("unsupported verified evaluation schema_version %q", ev.SchemaVersion)
	}
	if ev.VerifierKeyID != res.KeyID {
		return EvaluationResult{}, "SKGATE-EVALUATION-SIGNATURE-INVALID", errors.New("verifier_key_id in the payload is not the key that signed it")
	}
	// The evaluation must be about exactly this package AND exactly the tree the evidence binds (and skrun would run).
	if ev.Subject.PackageDigest != packageDigest {
		return EvaluationResult{}, "SKGATE-EVALUATION-SUBJECT-MISMATCH", errors.New("the verified evaluation is about another package digest")
	}
	if treeDigest == "" {
		return EvaluationResult{}, "SKGATE-EVALUATION-SUBJECT-MISMATCH", errors.New("the security evidence carries no subject.tree_digest to bind the evaluation to")
	}
	if err := digest.ValidateSHA256(ev.Subject.TreeDigest); err != nil {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", fmt.Errorf("subject.tree_digest: %w", err)
	}
	if ev.Subject.TreeDigest != treeDigest || ev.Subject.ArtifactDigest != treeDigest {
		return EvaluationResult{}, "SKGATE-EVALUATION-SUBJECT-MISMATCH", errors.New("the verified evaluation is about another tree digest than the signed evidence")
	}
	verifiedAt, err := time.Parse(time.RFC3339, ev.VerifiedAt)
	if err != nil || verifiedAt.After(now.Add(evidenceClockSkew)) {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("verified_at is missing, malformed or in the future")
	}
	exp, err := time.Parse(time.RFC3339, ev.ExpiresAt)
	if err != nil {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("expires_at is missing or malformed")
	}
	if !now.Before(exp) {
		return EvaluationResult{}, "SKGATE-EVALUATION-EXPIRED", fmt.Errorf("the verified evaluation expired at %s", exp.UTC().Format(time.RFC3339))
	}
	// Internal consistency: flags the verifier recomputed must agree with its own counts; a contradiction is a refusal, never a pass.
	if ev.Passed && !ev.ExecutedAllRequired {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("passed=true although executed_all_required=false")
	}
	if ev.ExecutedAllRequired && (ev.Counts.Required <= 0 || ev.Counts.Executed < ev.Counts.Required) {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("executed_all_required=true contradicts the counts (no required case, or fewer executed than required)")
	}
	if ev.RecordDigest == "" || ev.SpecDigest == "" || ev.SuiteDigest == "" || ev.AuthorizationID == "" {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("record_digest, spec_digest, suite_digest and authorization_id are required")
	}
	if ev.DriverDigest != "" && digest.ValidateSHA256(ev.DriverDigest) != nil {
		return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("driver_digest must be sha256:<64 hex> or empty")
	}
	if ev.ModelBinding != nil {
		if ev.ModelMode != ProviderModelMode {
			return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", errors.New("model_binding is present although model_mode is not provider")
		}
		if err := ev.ModelBinding.validate(); err != nil {
			return EvaluationResult{}, "SKGATE-EVALUATION-PAYLOAD-INVALID", err
		}
	}
	return EvaluationResult{
		Check:           EvaluationCheck(ev.ExecutedAllRequired, ev.CoverageSufficient, ev.Passed),
		RecordDigest:    ev.RecordDigest,
		SpecDigest:      ev.SpecDigest,
		SuiteDigest:     ev.SuiteDigest,
		AuthorizationID: ev.AuthorizationID,
		Bridge:          ev.IsolationBridge,
		HarnessAdapter:  ev.HarnessAdapter,
		ModelMode:       ev.ModelMode,
		Backend:         ev.IsolationBackend,
		SignerKeyID:     res.KeyID,
		RunnerKeyID:     ev.RunnerKeyID,
		DriverDigest:    ev.DriverDigest,
		ModelBinding:    ev.ModelBinding,
	}, "", nil
}
