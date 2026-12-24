package testutil

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

// VerifiedEvaluationPayloadType is skeval's Verified Evaluation payload type.
const VerifiedEvaluationPayloadType = "application/vnd.skeval.verified-evaluation.v1+json"

// The provider configuration of ProductionEvaluation, authorized by ProductionEvaluationPolicy. Ids and digests only, no key material.
var (
	ProdDriver    = "sha256:" + strings.Repeat("d", 64)
	ProdRegistry  = strings.Repeat("e", 64)
	ProdProject   = "11111111-2222-4333-8444-555555555555"
	ProdAttestKey = "sha256:" + strings.Repeat("f", 64)
	ProdRunnerKey = "sha256:" + strings.Repeat("5", 64)
	ProdSpec      = "sha256:" + strings.Repeat("2", 64)
	ProdSuite     = "sha256:" + strings.Repeat("3", 64)
)

// ProductionEvaluation is a Verified Evaluation (skeval, as JSON members) that a production gate admits: the ADP agent harness with a real provider
// model, a pinned driver, attested model calls and an allowed runner key. verifierKeyID is the id the verifier key is listed under.
func ProductionEvaluation(pkg, tree string, now time.Time, verifierKeyID string) map[string]any {
	return map[string]any{
		"schema_version": "skeval.verified-evaluation/v1",
		"subject":        map[string]any{"artifact_digest": tree, "package_digest": pkg, "tree_digest": tree},
		"record_digest":  "sha256:" + strings.Repeat("1", 64), "spec_digest": ProdSpec, "suite_digest": ProdSuite,
		"authorization_id": "ea-1", "authorization_digest": "sha256:" + strings.Repeat("4", 64), "task_id": "t", "run_id": "r",
		"runner_key_id": ProdRunnerKey, "runner_identity": "runner", "runner_version": "1", "runner_digest": "sha256:" + strings.Repeat("6", 64),
		"harness_digest": "sha256:" + strings.Repeat("7", 64), "isolation_backend": "adp-harness:docker", "isolation_bridge": "adp-harness-driver",
		"policy_digest": "sha256:" + strings.Repeat("8", 64), "verifier_policy_digest": "sha256:" + strings.Repeat("9", 64), "model_mode": "provider", "harness_adapter": "adp-harness",
		"counts":              map[string]any{"required": 6, "executed": 6, "passed": 6, "failed": 0, "skipped": 0, "errors": 0},
		"coverage_sufficient": true, "executed_all_required": true, "passed": true,
		"observations_digest": "sha256:" + strings.Repeat("a", 64), "results_digest": "sha256:" + strings.Repeat("b", 64),
		"verified_at": now.UTC().Format(time.RFC3339), "expires_at": now.Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"verifier_key_id": verifierKeyID,
		"driver_digest":   ProdDriver,
		"model_binding": map[string]any{
			"kind": "adp-model-call", "provider": "scaleway", "host": "api.scaleway.ai", "project": ProdProject, "model_ref": "scaleway/mistral-small",
			"model": "mistral-small-3.2-24b-instruct-2506", "registry_digest": ProdRegistry, "calls": 6, "attestation_key_ids": []any{ProdAttestKey},
			"attestations_digest": "sha256:" + strings.Repeat("c", 64),
		},
	}
}

// SignEvaluation signs a Verified Evaluation map as skeval's verifier does.
func SignEvaluation(ve map[string]any, priv ed25519.PrivateKey, keyID string) *attestation.DSSEEnvelope {
	b, err := json.Marshal(ve)
	if err != nil {
		panic(err)
	}
	return SignRaw(VerifiedEvaluationPayloadType, b, priv, keyID)
}

// ProductionEvaluationPolicy is the policy.evaluation block (as JSON members) that ProductionEvaluation satisfies.
func ProductionEvaluationPolicy() map[string]any {
	return map[string]any{
		"environment":  "assurance-eval",
		"pinned_specs": []any{map[string]any{"spec_digest": ProdSpec, "suite_digest": ProdSuite}},
		"runner_keys":  []any{ProdRunnerKey},
		"limits":       map[string]any{"timeout_seconds": 60, "max_memory_mb": 256, "max_pids": 64, "max_output_bytes": 1 << 20, "max_cpu_seconds": 60, "max_executions": 16},
		"executables":  []any{map[string]any{"name": "sh", "sha256": "sha256:" + strings.Repeat("0", 64)}},
		"provider_model": map[string]any{"enabled": true, "max_requests": 40, "max_input_tokens": 200000, "max_output_tokens": 30000,
			"attestation": map[string]any{"key_ids": []any{ProdAttestKey}, "providers": []any{map[string]any{
				"provider": "scaleway", "host": "api.scaleway.ai", "project": ProdProject, "model_refs": []any{"scaleway/mistral-small"}, "registry_digests": []any{ProdRegistry}}}}},
		"adp_harness": map[string]any{"driver_digests": []any{ProdDriver}},
	}
}

// ProductionAssurance is the assurance block (as JSON members) of a production policy: every production invariant set.
func ProductionAssurance() map[string]any {
	return map[string]any{"provider": "skil", "minimum_version": "0.6.0", "maximum_age": "168h", "require_complete": true, "require_evaluation": true, "require_tree_digest": true, "require_sbom": true}
}

// ProductionSignatures is the signatures block (as JSON members) of a production policy: signature and provenance verification required, keys
// only from the trust registry. Use it with ProductionProvenance.
func ProductionSignatures() map[string]any {
	return map[string]any{"required": true, "trusted_identities": []string{}, "trust_bundle": true}
}

// ProductionDenied and ProductionApproval are the capability lists of the production baseline (policy.ProductionDeniedCapabilities,
// policy.ProductionApprovalCapabilities; internal/policy tests check they are equal).
var (
	ProductionDenied   = []string{"arbitrary_shell", "unrestricted_network", "unrestricted_secret_access"}
	ProductionApproval = []string{"external_api", "filesystem_write"}
)

// ProductionCapabilities is the capabilities block (as JSON members) of a production policy: exactly the production baseline.
func ProductionCapabilities() map[string]any {
	return map[string]any{"deny": append([]string(nil), ProductionDenied...), "approval_required": append([]string(nil), ProductionApproval...)}
}

// ProductionProvenance is the provenance block of a production policy.
func ProductionProvenance() map[string]any { return map[string]any{"required": true} }

// Provenance signs an in-toto statement about pkg (the package digest) with a builder key: what signatures.required and provenance.required verify.
func Provenance(pkg string, priv ed25519.PrivateKey, keyID string) *attestation.DSSEEnvelope {
	st := map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
		"subject":   []any{map[string]any{"name": "skill.tgz", "digest": map[string]any{"sha256": strings.TrimPrefix(pkg, "sha256:")}}},
		"predicate": map[string]any{"buildDefinition": map[string]any{"buildType": "test"}}}
	b, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	return SignRaw("application/vnd.in-toto+json", b, priv, keyID)
}
