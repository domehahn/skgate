package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/semver"
)

const SchemaVersion = "1.0.0"

var (
	sha256Pin   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hex64       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

type Policy struct {
	SchemaVersion string           `json:"schema_version"`
	Name          string           `json:"name"`
	Environments  []string         `json:"environments"`
	Assurance     AssurancePolicy  `json:"assurance"`
	Signatures    SignaturePolicy  `json:"signatures"`
	Capabilities  CapabilityPolicy `json:"capabilities"`
	Provenance    ProvenancePolicy `json:"provenance"`
	Risk          RiskPolicy       `json:"risk"`
	Runtime       RuntimePolicy    `json:"runtime"`
	// ArtifactKinds are the artifact kinds this policy admits (skillspec docs/artifact-kinds.md): "skill" and "hook". Absent: skills only. A hook
	// package is admitted only when "hook" is listed; listing a kind relaxes no other rule (the production baseline is the same for every kind).
	ArtifactKinds []string `json:"artifact_kinds,omitempty"`
	// Evaluation switches this skgate into assurance mode for evaluation runs (docs/EVALUATION_ISSUER.md). Absent: the evaluation endpoints are off.
	Evaluation *EvaluationPolicy `json:"evaluation,omitempty"`
	// Offline enables signed offline-decision bundles (pkg/offline, E06-R026). Absent: skgate issues none, and a consumer must not act offline.
	Offline *OfflinePolicy `json:"offline,omitempty"`

	// registryApplied is set by WithRegistryKeys: the keys of this policy value came from a verified trust registry, not from the file.
	registryApplied bool
}

// OfflinePolicy is the explicit, time-bound permission to act on admission decisions without reaching the gate.
type OfflinePolicy struct {
	// MaxTTLSeconds is the longest an offline bundle may be valid: 60 .. 604800 (7 days). A bundle never outlives a decision it carries.
	MaxTTLSeconds int `json:"max_ttl_seconds"`
}

// MaxOfflineTTLSeconds is the ceiling of offline.max_ttl_seconds (pkg/offline.MaxLifetime).
const MaxOfflineTTLSeconds = 7 * 24 * 3600

// EvaluationPolicy configures the Evaluation Authorization issuer (assurance mode): skgate, as the assurance authority, signs the twin Evaluation
// Authorizations skeval and skrun consume (skeval docs/EVALUATION_AUTHORIZATION.md). It issues NO execution authorization and no decision. Nothing here
// can promote: the environment must be assurance-* and is never an admission environment.
type EvaluationPolicy struct {
	// Environment is the one assurance-* environment this issuer serves; it must not appear in policy.environments.
	Environment string `json:"environment"`
	// PinnedSpecs are the (spec digest, suite digest) pairs a run may be authorized for: the specification is reviewed and pinned here, an
	// authorization for any other specification is refused. At least one.
	PinnedSpecs []PinnedSpec `json:"pinned_specs"`
	// RunnerKeys are the evaluation-runner key ids (sha256:<hex>) authorizations may be issued to. At least one.
	RunnerKeys []string `json:"runner_keys"`
	// Limits are the ceilings written into every authorization (the specification may ask for less, never more).
	Limits EvaluationLimits `json:"limits"`
	// AllowWorkspaceWrite lets a caller request a writable workspace. Default false.
	AllowWorkspaceWrite bool `json:"allow_workspace_write,omitempty"`
	// TTLSeconds is the validity of an issued authorization (default 600, at most 3600).
	TTLSeconds int `json:"ttl_seconds,omitempty"`
	// Executables are the binaries (commands AND interpreters) an evaluation may start, by base name and sha256 of the file. They are written into every
	// authorization; skrun refuses to start any other file and skeval's verifier refuses a record whose receipt shows another one. At least one.
	Executables []EvaluationExecutable `json:"executables"`
	// ProviderModel lets a request ask for `model: "provider"` (a real model served by the skeval runner through its metered loopback endpoint, e.g. for
	// the adp-harness adapter). Absent or disabled: only `model: "scripted"` is issued. Enabled: every budget value is a hard ceiling (> 0) that is
	// written into the authorization as capabilities.model_budget; skeval's runner refuses the request that would exceed it.
	ProviderModel *ProviderModelPolicy `json:"provider_model,omitempty"`
	// ADPHarness pins what an adp-harness evaluation must have run with to count at a production gate (docs/EVALUATION_ISSUER.md, section 2).
	ADPHarness *ADPHarnessPolicy `json:"adp_harness,omitempty"`
}

// ADPHarnessPolicy pins the ADP agent harness drivers. At a production gate an adp-harness evaluation whose driver_digest is not listed here is
// refused (SKGATE-EVALUATION-DRIVER-NOT-PINNED); absent or empty, no adp-harness evaluation counts for production.
type ADPHarnessPolicy struct {
	DriverDigests []string `json:"driver_digests"`
}

// ProviderModelPolicy enables provider-model evaluations for the issuer's assurance environment, with a hard budget (skeval evalauth.ModelBudget).
type ProviderModelPolicy struct {
	Enabled         bool `json:"enabled"`
	MaxRequests     int  `json:"max_requests"`
	MaxInputTokens  int  `json:"max_input_tokens"`
	MaxOutputTokens int  `json:"max_output_tokens"`
	// Attestation names the model-call attestation keys and the provider configurations a production adp-harness evaluation must be bound to
	// (SKGATE-EVALUATION-MODEL-UNATTESTED, SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED). Absent: no provider-model evaluation counts for production.
	// It is admission policy and independent of Enabled (which only governs issuance of model=provider authorizations).
	Attestation *ModelAttestationPolicy `json:"attestation,omitempty"`
}

// ModelAttestationPolicy authorizes the ADP provider service keys (key ids of purpose model-provider-attestation, sha256:<hex of sha256(raw
// public key)>) and the provider configurations whose attested model calls count for production.
type ModelAttestationPolicy struct {
	KeyIDs    []string           `json:"key_ids"`
	Providers []AttestedProvider `json:"providers"`
}

// AttestedProvider is one authorized provider configuration of ADP's release-bound plugin registry. A model_binding matches it when provider, host
// and project are equal and model_ref and registry_digest are among the listed ones.
type AttestedProvider struct {
	Provider        string   `json:"provider"`
	Host            string   `json:"host"`
	Project         string   `json:"project"`
	ModelRefs       []string `json:"model_refs"`
	RegistryDigests []string `json:"registry_digests"`
}

// Authorizes reports whether the provider entry matches a binding's provider configuration exactly.
func (a AttestedProvider) Authorizes(provider, host, project, modelRef, registryDigest string) bool {
	return a.Provider == provider && a.Host == host && a.Project == project && slices.Contains(a.ModelRefs, modelRef) && slices.Contains(a.RegistryDigests, registryDigest)
}

// ProviderModelEnabled reports whether the policy grants model=provider authorizations (with a validated budget).
func (ev *EvaluationPolicy) ProviderModelEnabled() bool {
	return ev != nil && ev.ProviderModel != nil && ev.ProviderModel.Enabled
}

// EvaluationExecutable pins one binary of an evaluation.
type EvaluationExecutable struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// PinnedSpec is one reviewed evaluation specification.
type PinnedSpec struct {
	SpecDigest  string `json:"spec_digest"`
	SuiteDigest string `json:"suite_digest"`
}

// EvaluationLimits mirror skeval's evalauth.Limits.
type EvaluationLimits struct {
	TimeoutSeconds int   `json:"timeout_seconds"`
	MaxMemoryMB    int   `json:"max_memory_mb"`
	MaxPIDs        int   `json:"max_pids"`
	MaxOutputBytes int64 `json:"max_output_bytes"`
	MaxCPUSeconds  int   `json:"max_cpu_seconds"`
	MaxExecutions  int   `json:"max_executions"`
}

// AssuranceEnvironmentPrefix is the mandatory name prefix of every evaluation environment.
const AssuranceEnvironmentPrefix = "assurance-"

// MaxEvaluationTTLSeconds is the longest validity of an evaluation authorization.
const MaxEvaluationTTLSeconds = 3600

type AssurancePolicy struct {
	Provider        string `json:"provider"`
	MinimumVersion  string `json:"minimum_version"`
	MaximumAge      string `json:"maximum_age"`
	RequireComplete bool   `json:"require_complete"`
	// AllowUnsignedEvidence is a TEST-ONLY switch: the assurance claims (passed, complete, risk, capabilities, provider, completed_at) are then
	// taken from the request body instead of signed evidence. Decisions made this way are never signed for skrun, and the server refuses to
	// start with this set when run with --production.
	AllowUnsignedEvidence bool `json:"allow_unsigned_evidence,omitempty"`
	// StandInEnvironments names the NON-production environments in which an evaluation labelled harness_adapter=stand-in is accepted. Production refuses a
	// policy that lists any, and an environment named like production is refused here.
	StandInEnvironments []string `json:"stand_in_environments,omitempty"`
	// PrereleaseEnvironments names the NON-production environments in which a subject whose version is a SemVer 2.0.0 pre-release (for example
	// 1.4.0-rc.1) may be admitted (skillspec docs/package-layout.md, Versioning). Every other environment denies a pre-release with
	// SKGATE-PRERELEASE-NOT-AUTHORIZED, a production gate always with SKGATE-PRERELEASE-IN-PRODUCTION; production refuses a policy that lists any,
	// and an environment named like production is refused here.
	PrereleaseEnvironments []string `json:"prerelease_environments,omitempty"`
	// RequireSignedVersion refuses signed evidence whose subject carries no version (skil SecurityEvidenceV1 subject.version): the version, and
	// with it the pre-release decision, then comes from the signature instead of the request body.
	RequireSignedVersion bool `json:"require_signed_version,omitempty"`
	// RequireTreeDigest refuses evidence whose signed payload carries no subject.tree_digest: the digest of the unpacked package that skrun binds
	// (S-18). Without it a package can be admitted but never run by skrun.
	RequireTreeDigest bool `json:"require_tree_digest,omitempty"`
	// ReviewRequiresApproval makes a skil REVIEW verdict (findings that need a human look, no BLOCK) an approval case instead of a DENY: the
	// decision is REVIEW_REQUIRED unless a valid signed approval for the capability ReviewApprovalCapability is present (S-19). Completeness is
	// unaffected: require_complete still applies. BLOCK/FAIL verdicts and an UNSAFE closure are never approvable.
	ReviewRequiresApproval bool `json:"review_requires_approval,omitempty"`
	// RequireEvaluation makes a signed Verified Evaluation (skeval, payload type application/vnd.skeval.verified-evaluation.v1+json, signed by a key
	// with purpose evaluation-verifier) a precondition of ALLOW: the `evaluation` check is derived from it and must be "executed" (all required
	// cases executed, coverage sufficient, passed). It never replaces require_complete, it adds to it, and it is the only way an evaluation counts.
	RequireEvaluation bool `json:"require_evaluation,omitempty"`
	// ScriptedEvaluationEnvironments names the environments in which a purely scripted evaluation (harness adapter skeval-scripted: no agent, no
	// model) counts as admission evidence. Decision D7: only an explicitly configured development environment named "dev" may be listed; every other
	// environment (staging included) refuses a scripted evaluation with SKGATE-EVALUATION-SCRIPTED-ONLY, and production refuses a policy that lists any.
	ScriptedEvaluationEnvironments []string `json:"scripted_evaluation_environments,omitempty"`
	// RequireSBOM refuses signed evidence that carries no per-skill bill of materials (skil `sbom` member, format skil.skill-bom/v1) bound to the
	// package digest and to the signed subject.tree_digest. An SBOM that is present is always verified (bound, sorted, bom_digest recomputed), with
	// or without this switch; the switch makes its absence a denial. Production requires it (docs/PRODUCTION_INVARIANTS.md).
	RequireSBOM bool `json:"require_sbom,omitempty"`
}

// ScriptedEvaluationEnvironment is the one environment name decision D7 allows in assurance.scripted_evaluation_environments.
const ScriptedEvaluationEnvironment = "dev"

// AcceptsScriptedEvaluation reports whether a purely scripted evaluation counts for env (decision D7): only when env is the explicitly configured "dev"
// environment of this policy. A production server never accepts one (the caller checks Evaluator.Production as well).
func (p Policy) AcceptsScriptedEvaluation(env string) bool {
	return env == ScriptedEvaluationEnvironment && slices.Contains(p.Assurance.ScriptedEvaluationEnvironments, env) && slices.Contains(p.Environments, env)
}

// ReviewApprovalCapability is the capability name a signed approval must carry to accept a REVIEW verdict.
const ReviewApprovalCapability = "accept-review-verdict"

// ExecutablePin pins one authorized command to a resolved binary. Path must be absolute and symlink-free (what filepath.EvalSymlinks returns);
// SHA256 (sha256:<hex>) is the digest of the binary. skrun refuses to run when its own resolution differs.
type ExecutablePin struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
}

type SignaturePolicy struct {
	Required          bool     `json:"required"`
	TrustedIdentities []string `json:"trusted_identities"`
	// TrustedKeys are the reviewed DSSE verification keys (id, algorithm, PEM). DSSE evidence is verified only against these.
	TrustedKeys []attestation.TrustedKey `json:"trusted_keys,omitempty"`
	// Threshold is the number of distinct trusted keys that must sign (default 1).
	Threshold int `json:"threshold,omitempty"`
	// TrustBundle says the trusted keys do NOT live in this file: they come from a root-signed, versioned, rollback-protected trust registry
	// (docs/TRUST_REGISTRY.md, `skgate serve --trust-bundle`). The policy must then list no key itself, and serve refuses to start without the bundle.
	TrustBundle bool `json:"trust_bundle,omitempty"`
}

// WithRegistryKeys returns the policy with the keys of a verified trust registry installed, validated like a policy that listed them itself.
func (p Policy) WithRegistryKeys(trusted, approvers []attestation.TrustedKey) (Policy, error) {
	if !p.Signatures.TrustBundle {
		return Policy{}, fmt.Errorf("policy.signatures.trust_bundle is not set: refusing to mix inline keys with a trust registry")
	}
	q := p
	q.Signatures.TrustedKeys = append([]attestation.TrustedKey(nil), trusted...)
	q.Capabilities.ApproverKeys = append([]attestation.TrustedKey(nil), approvers...)
	q.Signatures.TrustBundle = false
	if err := q.Validate(); err != nil {
		return Policy{}, fmt.Errorf("the trust registry does not fit the policy: %w", err)
	}
	q.Signatures.TrustBundle = true
	q.registryApplied = true
	return q, nil
}

type CapabilityPolicy struct {
	Deny             []string `json:"deny"`
	ApprovalRequired []string `json:"approval_required"`
	// ApproverKeys are the reviewed keys whose signed approval records can satisfy approval_required. They must be distinct from the
	// evidence keys (signatures.trusted_keys): whoever produces evidence cannot approve its own capabilities.
	ApproverKeys []attestation.TrustedKey `json:"approver_keys,omitempty"`
}

type ProvenancePolicy struct {
	Required bool `json:"required"`
	// TrustedBuilders pins the builder ids a GitHub attestation may name; without it GitHub attestations are never accepted.
	TrustedBuilders []string `json:"trusted_builders,omitempty"`
}
type RiskPolicy struct {
	Maximum string `json:"maximum"`
}

type RuntimePolicy struct {
	AllowedCommands     []string `json:"allowed_commands"`
	AllowedSecrets      []string `json:"allowed_secrets"`
	AllowWorkspaceWrite bool     `json:"allow_workspace_write"`
	AllowNetwork        bool     `json:"allow_network"`
	TimeoutSeconds      int      `json:"timeout_seconds"`
	MaxOutputBytes      int64    `json:"max_output_bytes"`
	// Executables pins command basenames (allowed_commands) to a resolved binary; the pins are copied into the execution authorization.
	Executables map[string]ExecutablePin `json:"executables,omitempty"`
	// RequireExecutablePins refuses to issue an execution authorization for a command without a pin.
	RequireExecutablePins bool `json:"require_executable_pins,omitempty"`
}

// Artifact kinds (skillspec docs/artifact-kinds.md). A package without a declared kind is a skill; a hook is explicit, never a default.
const (
	KindSkill = "skill"
	KindHook  = "hook"
)

// ValidArtifactKind reports whether kind is one of the kinds the supply chain knows.
func ValidArtifactKind(kind string) bool { return kind == KindSkill || kind == KindHook }

// AdmitsKind reports whether the policy admits artifacts of kind. Without artifact_kinds only skills are admitted.
func (p Policy) AdmitsKind(kind string) bool {
	if len(p.ArtifactKinds) == 0 {
		return kind == KindSkill
	}
	return slices.Contains(p.ArtifactKinds, kind)
}

func Load(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("parse policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

func (p Policy) Validate() error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported policy schema_version %q", p.SchemaVersion)
	}
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("policy name is required")
	}
	if len(p.Environments) == 0 {
		return fmt.Errorf("at least one environment is required")
	}
	if p.Assurance.Provider == "" {
		return fmt.Errorf("assurance.provider is required")
	}
	for i, k := range p.ArtifactKinds {
		if !ValidArtifactKind(k) {
			return fmt.Errorf("artifact_kinds[%d]: unknown artifact kind %q (want %q or %q)", i, k, KindSkill, KindHook)
		}
		if slices.Contains(p.ArtifactKinds[:i], k) {
			return fmt.Errorf("artifact_kinds lists %q twice", k)
		}
	}
	if p.Offline != nil && (p.Offline.MaxTTLSeconds < 60 || p.Offline.MaxTTLSeconds > MaxOfflineTTLSeconds) {
		return fmt.Errorf("offline.max_ttl_seconds must be between 60 and %d", MaxOfflineTTLSeconds)
	}
	if _, err := semver.Parse(p.Assurance.MinimumVersion); err != nil {
		return fmt.Errorf("assurance.minimum_version: %w", err)
	}
	if p.Assurance.MaximumAge != "" {
		if _, err := time.ParseDuration(p.Assurance.MaximumAge); err != nil {
			return fmt.Errorf("assurance.maximum_age: %w", err)
		}
	}
	validRisk := []string{"low", "medium", "high", "critical"}
	if !slices.Contains(validRisk, strings.ToLower(p.Risk.Maximum)) {
		return fmt.Errorf("risk.maximum must be low, medium, high, or critical")
	}
	// A registry-backed policy lists no key by design; its keys are checked (this rule included) when WithRegistryKeys installs them.
	pendingRegistry := p.Signatures.TrustBundle && !p.registryApplied
	if p.Signatures.Required && !pendingRegistry && len(p.Signatures.TrustedIdentities) == 0 && len(p.Signatures.TrustedKeys) == 0 {
		return fmt.Errorf("trusted_identities or trusted_keys required when signatures.required=true")
	}
	if p.Signatures.Threshold < 0 || p.Signatures.Threshold > len(p.Signatures.TrustedKeys) && len(p.Signatures.TrustedKeys) > 0 {
		return fmt.Errorf("signatures.threshold must be between 1 and the number of trusted_keys")
	}
	if err := p.validateKeys(); err != nil {
		return err
	}
	for _, e := range p.Environments {
		if strings.HasPrefix(e, AssuranceEnvironmentPrefix) {
			return fmt.Errorf("environments[%s]: %s* environments are evaluation-only and can never be admission environments", e, AssuranceEnvironmentPrefix)
		}
	}
	for _, e := range p.Assurance.StandInEnvironments {
		if IsProductionEnvironment(e) {
			return fmt.Errorf("assurance.stand_in_environments: %q is a production environment, a stand-in evaluation never counts there", e)
		}
		if !slices.Contains(p.Environments, e) {
			return fmt.Errorf("assurance.stand_in_environments: %q is not one of the environments this policy serves", e)
		}
	}
	for _, e := range p.Assurance.PrereleaseEnvironments {
		if IsProductionEnvironment(e) {
			return fmt.Errorf("assurance.prerelease_environments: %q is a production environment, a pre-release is never admitted there", e)
		}
		if !slices.Contains(p.Environments, e) {
			return fmt.Errorf("assurance.prerelease_environments: %q is not one of the environments this policy serves", e)
		}
	}
	for _, e := range p.Assurance.ScriptedEvaluationEnvironments {
		if e != ScriptedEvaluationEnvironment {
			return fmt.Errorf("assurance.scripted_evaluation_environments: %q is refused: a scripted (model-less) evaluation counts only in the explicitly configured development environment %q (decision D7)", e, ScriptedEvaluationEnvironment)
		}
		if !slices.Contains(p.Environments, e) {
			return fmt.Errorf("assurance.scripted_evaluation_environments: %q is not one of the environments this policy serves", e)
		}
	}
	if err := p.validateEvaluation(); err != nil {
		return err
	}
	if p.Runtime.TimeoutSeconds <= 0 {
		return fmt.Errorf("runtime.timeout_seconds must be > 0")
	}
	if p.Runtime.MaxOutputBytes <= 0 {
		return fmt.Errorf("runtime.max_output_bytes must be > 0")
	}
	for name, pin := range p.Runtime.Executables {
		if !slices.Contains(p.Runtime.AllowedCommands, name) {
			return fmt.Errorf("runtime.executables[%s]: not an allowed command", name)
		}
		if !strings.HasPrefix(pin.Path, "/") || strings.Contains(pin.Path, "..") || filepath.Base(pin.Path) == "" {
			return fmt.Errorf("runtime.executables[%s]: path must be an absolute, resolved path", name)
		}
		if pin.SHA256 != "" && !sha256Pin.MatchString(pin.SHA256) {
			return fmt.Errorf("runtime.executables[%s]: sha256 must be sha256:<64 hex>", name)
		}
	}
	if p.Runtime.RequireExecutablePins {
		for _, c := range p.Runtime.AllowedCommands {
			if _, ok := p.Runtime.Executables[c]; !ok {
				return fmt.Errorf("runtime.require_executable_pins: allowed command %q has no runtime.executables pin", c)
			}
		}
	}
	return nil
}

func (p Policy) validateEvaluation() error {
	if p.Assurance.RequireEvaluation && !(p.Signatures.TrustBundle && !p.registryApplied) {
		n := 0
		for _, k := range p.Signatures.TrustedKeys {
			if k.Purpose == attestation.PurposeEvaluationVerifier {
				n++
			}
		}
		if n == 0 {
			return fmt.Errorf("assurance.require_evaluation needs at least one signatures.trusted_keys entry with purpose %q", attestation.PurposeEvaluationVerifier)
		}
	}
	ev := p.Evaluation
	if ev == nil {
		return nil
	}
	if !strings.HasPrefix(ev.Environment, AssuranceEnvironmentPrefix) || len(ev.Environment) == len(AssuranceEnvironmentPrefix) || len(ev.Environment) > 64 {
		return fmt.Errorf("evaluation.environment must be an %s<name> environment", AssuranceEnvironmentPrefix)
	}
	// (policy.environments may not contain assurance-* names at all, checked in Validate, so this environment is never an admission environment.)
	if len(ev.PinnedSpecs) == 0 {
		return fmt.Errorf("evaluation.pinned_specs must pin at least one reviewed specification")
	}
	for i, ps := range ev.PinnedSpecs {
		if !sha256Pin.MatchString(ps.SpecDigest) || !sha256Pin.MatchString(ps.SuiteDigest) {
			return fmt.Errorf("evaluation.pinned_specs[%d]: spec_digest and suite_digest must be sha256:<64 hex>", i)
		}
	}
	if len(ev.RunnerKeys) == 0 {
		return fmt.Errorf("evaluation.runner_keys must list at least one evaluation-runner key id")
	}
	for _, k := range ev.RunnerKeys {
		if !sha256Pin.MatchString(k) {
			return fmt.Errorf("evaluation.runner_keys: %q is not a key id sha256:<64 hex>", k)
		}
	}
	if len(ev.Executables) == 0 || len(ev.Executables) > 32 {
		return fmt.Errorf("evaluation.executables must pin between 1 and 32 binaries (name and sha256): an evaluation never starts an unpinned binary")
	}
	seenExe := map[string]bool{}
	for i, x := range ev.Executables {
		if x.Name == "" || x.Name != filepath.Base(x.Name) || x.Name == "." || x.Name == ".." || !sha256Pin.MatchString(x.SHA256) || seenExe[x.Name] {
			return fmt.Errorf("evaluation.executables[%d]: a base name (no path) and sha256:<64 hex>, each name once", i)
		}
		seenExe[x.Name] = true
	}
	l := ev.Limits
	if l.TimeoutSeconds < 1 || l.TimeoutSeconds > 600 || l.MaxMemoryMB < 1 || l.MaxMemoryMB > 4096 || l.MaxPIDs < 1 || l.MaxPIDs > 512 ||
		l.MaxOutputBytes < 1 || l.MaxOutputBytes > 16<<20 || l.MaxCPUSeconds < 1 || l.MaxCPUSeconds > 600 || l.MaxExecutions < 1 || l.MaxExecutions > 256 {
		return fmt.Errorf("evaluation.limits: every limit is required and must be inside timeout 1-600 s, memory 1-4096 MB, pids 1-512, output 1 B-16 MiB, cpu 1-600 s, executions 1-256")
	}
	if ev.TTLSeconds < 0 || ev.TTLSeconds > MaxEvaluationTTLSeconds {
		return fmt.Errorf("evaluation.ttl_seconds must be between 1 and %d", MaxEvaluationTTLSeconds)
	}
	if pm := ev.ProviderModel; pm != nil {
		switch {
		case pm.Enabled && (pm.MaxRequests <= 0 || pm.MaxInputTokens <= 0 || pm.MaxOutputTokens <= 0):
			return fmt.Errorf("evaluation.provider_model: enabled requires a hard budget, max_requests, max_input_tokens and max_output_tokens must all be > 0")
		case pm.MaxRequests < 0 || pm.MaxInputTokens < 0 || pm.MaxOutputTokens < 0:
			return fmt.Errorf("evaluation.provider_model: budget values must not be negative")
		}
		if err := p.validateModelAttestation(pm.Attestation); err != nil {
			return err
		}
	}
	if ah := ev.ADPHarness; ah != nil {
		if len(ah.DriverDigests) == 0 {
			return fmt.Errorf("evaluation.adp_harness.driver_digests must pin at least one driver digest (omit adp_harness to pin none)")
		}
		if err := uniquePins("evaluation.adp_harness.driver_digests", ah.DriverDigests); err != nil {
			return err
		}
	}
	return nil
}

// uniquePins requires every entry to be sha256:<64 lowercase hex> and listed once.
func uniquePins(where string, l []string) error {
	seen := map[string]bool{}
	for i, v := range l {
		if !sha256Pin.MatchString(v) {
			return fmt.Errorf("%s[%d]: %q is not sha256:<64 hex>", where, i, v)
		}
		if seen[v] {
			return fmt.Errorf("%s[%d]: %q is listed twice", where, i, v)
		}
		seen[v] = true
	}
	return nil
}

// validateModelAttestation checks evaluation.provider_model.attestation. The attestation keys are a trust root of their own purpose
// (model-provider-attestation): an id that is also an evaluation runner key or a trusted/approver key of this policy is refused.
func (p Policy) validateModelAttestation(a *ModelAttestationPolicy) error {
	if a == nil {
		return nil
	}
	const where = "evaluation.provider_model.attestation"
	if len(a.KeyIDs) == 0 {
		return fmt.Errorf("%s.key_ids must list at least one model-call attestation key id", where)
	}
	if err := uniquePins(where+".key_ids", a.KeyIDs); err != nil {
		return err
	}
	for _, id := range a.KeyIDs {
		if p.Evaluation != nil && slices.Contains(p.Evaluation.RunnerKeys, id) {
			return fmt.Errorf("%s.key_ids: %q is also an evaluation runner key: one key, one purpose", where, id)
		}
		for _, k := range append(append([]attestation.TrustedKey(nil), p.Signatures.TrustedKeys...), p.Capabilities.ApproverKeys...) {
			if k.ID == id {
				return fmt.Errorf("%s.key_ids: %q is also a trusted key of purpose %q: one key, one purpose", where, id, k.Purpose)
			}
		}
	}
	if len(a.Providers) == 0 {
		return fmt.Errorf("%s.providers must list at least one authorized provider configuration", where)
	}
	for i, pr := range a.Providers {
		at := fmt.Sprintf("%s.providers[%d]", where, i)
		switch {
		case strings.TrimSpace(pr.Provider) == "" || pr.Provider != strings.TrimSpace(pr.Provider):
			return fmt.Errorf("%s.provider is required (registry provider id)", at)
		case !hostPattern.MatchString(pr.Host):
			return fmt.Errorf("%s.host %q must be a lowercase DNS host name (no scheme, port or path)", at, pr.Host)
		case pr.Project != "" && !uuidPattern.MatchString(pr.Project):
			return fmt.Errorf("%s.project must be a lowercase UUID or empty", at)
		case len(pr.ModelRefs) == 0:
			return fmt.Errorf("%s.model_refs must list at least one registry model ref", at)
		case len(pr.RegistryDigests) == 0:
			return fmt.Errorf("%s.registry_digests must list at least one registry digest", at)
		}
		for _, m := range pr.ModelRefs {
			if strings.TrimSpace(m) == "" || m != strings.TrimSpace(m) {
				return fmt.Errorf("%s.model_refs contains an empty or padded entry", at)
			}
		}
		for _, d := range pr.RegistryDigests {
			if !hex64.MatchString(d) {
				return fmt.Errorf("%s.registry_digests: %q is not 64 lowercase hex", at, d)
			}
		}
	}
	return nil
}

// IsProductionEnvironment reports whether an environment name denotes production ("production" or "prod", case and surrounding space ignored).
// Together with `skgate serve --production` (Evaluator.Production) it decides where the production evaluation rules apply: a stand-in never counts
// there, and neither does a purely scripted evaluation (harness adapter skeval-scripted).
func IsProductionEnvironment(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "production", "prod":
		return true
	}
	return false
}

// ValidateProduction adds the checks that only hold in production: no test-only switches, keys only from the trust registry, the assurance
// invariants (require_evaluation, require_complete, require_tree_digest, ...) all set, and no limit below the production baseline
// (ProductionBaselineViolations). Every production entry point (serve --production, evaluate --production) calls it; there is no flag that
// relaxes it.
func (p Policy) ValidateProduction() error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Assurance.AllowUnsignedEvidence {
		return fmt.Errorf("assurance.allow_unsigned_evidence is test-only and refused in production")
	}
	if len(p.Assurance.StandInEnvironments) > 0 {
		return fmt.Errorf("assurance.stand_in_environments is refused in production: a stand-in evaluation never counts for a production gate")
	}
	if len(p.Assurance.PrereleaseEnvironments) > 0 {
		return fmt.Errorf("assurance.prerelease_environments is refused in production: a production gate never admits a pre-release")
	}
	if !p.Signatures.TrustBundle {
		return fmt.Errorf("production requires signatures.trust_bundle: trusted keys come from a root-signed, versioned, rollback-protected trust registry (docs/TRUST_REGISTRY.md), never from keys listed in the policy file (those are for non-production use only)")
	}
	// The assurance invariants of a production gate (docs/PRODUCTION_INVARIANTS.md). Each one closes a path to an ALLOW without the evidence it
	// names: without require_evaluation a production gate admits with no evaluation at all, without require_complete on incomplete skil evidence,
	// without require_tree_digest a package skrun can never bind. None of them can be switched off for production.
	if missing := p.MissingProductionInvariants(); len(missing) > 0 {
		return fmt.Errorf("production requires %s: a production policy may not admit without them (docs/PRODUCTION_INVARIANTS.md)", strings.Join(missing, ", "))
	}
	if len(p.Assurance.ScriptedEvaluationEnvironments) > 0 {
		return fmt.Errorf("assurance.scripted_evaluation_environments is refused in production: a scripted (model-less) evaluation never counts for a production gate (decision D7)")
	}
	// The production baseline (docs/PRODUCTION_INVARIANTS.md, "Production baseline"): the admission limits a production policy may tighten but
	// never weaken. Fail closed: every violation is named with its rule id, and none of them can be switched off.
	if v := p.ProductionBaselineViolations(); len(v) > 0 {
		msgs := make([]string, len(v))
		for i, x := range v {
			msgs[i] = x.Rule + ": " + x.Message
		}
		return fmt.Errorf("production refuses a policy weaker than the production baseline: %s (docs/PRODUCTION_INVARIANTS.md)", strings.Join(msgs, "; "))
	}
	return nil
}

// Decision rule ids of the production baseline. ValidateProduction names them when it refuses a policy, and a production evaluator denies with
// them should it ever hold a policy that was not validated (fail closed).
const (
	RuleBaselineRisk     = "SKGATE-PRODUCTION-BASELINE-RISK"
	RuleBaselineDeny     = "SKGATE-PRODUCTION-BASELINE-DENY"
	RuleBaselineNetwork  = "SKGATE-PRODUCTION-BASELINE-NETWORK"
	RuleBaselineApproval = "SKGATE-PRODUCTION-BASELINE-APPROVAL"
)

// ProductionMaximumRisk is the highest risk.maximum a production policy may set (low or medium; high and critical are refused).
const ProductionMaximumRisk = "medium"

// ProductionDeniedCapabilities must all be in capabilities.deny of a production policy: a production gate never admits them, with or without
// approval.
func ProductionDeniedCapabilities() []string {
	return []string{"arbitrary_shell", "unrestricted_network", "unrestricted_secret_access"}
}

// ProductionApprovalCapabilities must each be in capabilities.approval_required (a signed approval by a trusted approver is needed) or in
// capabilities.deny (never admitted) of a production policy: a production gate never admits them on evidence alone.
func ProductionApprovalCapabilities() []string {
	return []string{"external_api", "filesystem_write"}
}

// BaselineViolation is one way a policy is weaker than the production baseline.
type BaselineViolation struct {
	Rule    string // one of the RuleBaseline* ids
	Field   string // the policy field, e.g. risk.maximum
	Message string
}

// RiskRank orders the risk levels (low < medium < high < critical). Anything else ranks above critical, so an unknown risk is never within a
// ceiling.
func RiskRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 99
	}
}

// ProductionBaselineViolations lists every way this policy is weaker than the production baseline: a risk ceiling above
// ProductionMaximumRisk, a deny list without every ProductionDeniedCapabilities entry, runtime.allow_network, and a
// ProductionApprovalCapabilities entry that is neither approval-required nor denied. Empty means the policy meets the baseline. Stricter values
// (a lower ceiling, more denied or approval-required capabilities) always pass.
//
// assurance.review_requires_approval is deliberately not part of it: false is the STRICTER setting (a skil REVIEW verdict is then a DENY, see the
// evaluator); true only lets a signed approval by a trusted approver accept such a verdict, which is the approval path the baseline keeps.
func (p Policy) ProductionBaselineViolations() []BaselineViolation {
	var out []BaselineViolation
	if RiskRank(p.Risk.Maximum) > RiskRank(ProductionMaximumRisk) {
		out = append(out, BaselineViolation{RuleBaselineRisk, "risk.maximum",
			fmt.Sprintf("risk.maximum=%s exceeds the production ceiling %s", p.Risk.Maximum, ProductionMaximumRisk)})
	}
	var missing []string
	for _, c := range ProductionDeniedCapabilities() {
		if !slices.Contains(p.Capabilities.Deny, c) {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		out = append(out, BaselineViolation{RuleBaselineDeny, "capabilities.deny",
			"capabilities.deny must contain " + strings.Join(missing, ", ") + ": a production gate never admits them"})
	}
	if p.Runtime.AllowNetwork {
		out = append(out, BaselineViolation{RuleBaselineNetwork, "runtime.allow_network",
			"runtime.allow_network=true is refused: a production execution authorization never grants network access"})
	}
	var unapproved []string
	for _, c := range ProductionApprovalCapabilities() {
		if !slices.Contains(p.Capabilities.ApprovalRequired, c) && !slices.Contains(p.Capabilities.Deny, c) {
			unapproved = append(unapproved, c)
		}
	}
	if len(unapproved) > 0 {
		out = append(out, BaselineViolation{RuleBaselineApproval, "capabilities.approval_required",
			"capabilities.approval_required (or capabilities.deny) must contain " + strings.Join(unapproved, ", ") + ": a production gate never admits them without a signed approval"})
	}
	return out
}

// MissingProductionInvariants lists the switches a production policy must set and this one does not (assurance.require_evaluation,
// assurance.require_complete, assurance.require_tree_digest, assurance.require_sbom, signatures.required, provenance.required). Empty means all are set.
func (p Policy) MissingProductionInvariants() []string {
	var missing []string
	if !p.Assurance.RequireEvaluation {
		missing = append(missing, "assurance.require_evaluation=true")
	}
	if !p.Assurance.RequireComplete {
		missing = append(missing, "assurance.require_complete=true")
	}
	if !p.Assurance.RequireTreeDigest {
		missing = append(missing, "assurance.require_tree_digest=true")
	}
	if !p.Assurance.RequireSBOM {
		missing = append(missing, "assurance.require_sbom=true")
	}
	// A valid evidence signature alone is never enough for a production ALLOW: the provenance (in-toto statement of a builder key about this
	// digest) and the artifact signature check are mandatory too.
	if !p.Signatures.Required {
		missing = append(missing, "signatures.required=true")
	}
	if !p.Provenance.Required {
		missing = append(missing, "provenance.required=true")
	}
	return missing
}

func (p Policy) SupportsEnvironment(env string) bool { return slices.Contains(p.Environments, env) }

// ApproverSet is every key allowed to sign approvals: capabilities.approver_keys (always purpose approver) and trusted_keys with purpose approver.
func (p Policy) ApproverSet() []attestation.TrustedKey {
	var out []attestation.TrustedKey
	for _, k := range p.Capabilities.ApproverKeys {
		k.Purpose = attestation.PurposeApprover
		out = append(out, k)
	}
	for _, k := range p.Signatures.TrustedKeys {
		if k.Purpose == attestation.PurposeApprover {
			out = append(out, k)
		}
	}
	return out
}

// validateKeys enforces the key authority model: every trusted key has exactly one known purpose, ids and key material are unique across all
// key lists (one key, one purpose, one role), scopes only name environments the policy serves, and signed evidence needs an evidence-provider.
func (p Policy) validateKeys() error {
	if p.Signatures.TrustBundle && !p.registryApplied {
		if len(p.Signatures.TrustedKeys) > 0 || len(p.Capabilities.ApproverKeys) > 0 {
			return fmt.Errorf("signatures.trust_bundle is set: trusted_keys and approver_keys must come from the trust registry, not from the policy file")
		}
		return nil
	}
	if p.Signatures.Threshold < 0 || p.Signatures.Threshold > len(p.Signatures.TrustedKeys) && len(p.Signatures.TrustedKeys) > 0 {
		return fmt.Errorf("signatures.threshold must be between 1 and the number of trusted_keys")
	}
	ids := map[string]bool{}
	material := map[string]string{}
	check := func(where string, k attestation.TrustedKey, implicit string) error {
		if k.ID == "" || ids[k.ID] {
			return fmt.Errorf("%s: key ids must be non-empty and unique across signatures.trusted_keys and capabilities.approver_keys (%q)", where, k.ID)
		}
		ids[k.ID] = true
		purpose := k.Purpose
		if implicit != "" {
			if purpose != "" && purpose != implicit {
				return fmt.Errorf("%s[%s]: purpose must be %q here, got %q", where, k.ID, implicit, purpose)
			}
			purpose = implicit
		}
		if purpose == "" {
			return fmt.Errorf("%s[%s]: missing \"purpose\" (one of %s, %s, %s, %s): a valid signature does not by itself entitle a key to judge evidence; see docs/MIGRATION.md",
				where, k.ID, attestation.PurposeEvidenceProvider, attestation.PurposeBuilder, attestation.PurposeApprover, attestation.PurposeEvaluationVerifier)
		}
		if !attestation.ValidPurpose(purpose) {
			return fmt.Errorf("%s[%s]: unknown purpose %q", where, k.ID, purpose)
		}
		if k.Algorithm != attestation.AlgEd25519 && k.Algorithm != attestation.AlgECDSAP256 {
			return fmt.Errorf("%s[%s]: unsupported algorithm %q", where, k.ID, k.Algorithm)
		}
		m, err := k.Material()
		if err != nil {
			return fmt.Errorf("%s[%s]: %w", where, k.ID, err)
		}
		if prev, dup := material[string(m)]; dup {
			return fmt.Errorf("%s[%s]: the same key material is already listed as %s: one key may hold one purpose only (separation of duties)", where, k.ID, prev)
		}
		material[string(m)] = where + "[" + k.ID + "] (" + purpose + ")"
		if k.Scope != nil {
			if len(k.Scope.Environments)+len(k.Scope.Tenants)+len(k.Scope.ArtifactNamespaces) == 0 {
				return fmt.Errorf("%s[%s]: scope is present but empty; omit it for an unscoped key", where, k.ID)
			}
			for _, e := range k.Scope.Environments {
				if !p.SupportsEnvironment(e) {
					return fmt.Errorf("%s[%s]: scope names environment %q which the policy does not serve", where, k.ID, e)
				}
			}
			for _, l := range [][]string{k.Scope.Tenants, k.Scope.ArtifactNamespaces} {
				for _, v := range l {
					if strings.TrimSpace(v) == "" {
						return fmt.Errorf("%s[%s]: scope contains an empty entry", where, k.ID)
					}
				}
			}
		}
		return nil
	}
	evidence := 0
	for _, k := range p.Signatures.TrustedKeys {
		if err := check("signatures.trusted_keys", k, ""); err != nil {
			return err
		}
		if k.Purpose == attestation.PurposeEvidenceProvider {
			evidence++
		}
	}
	for _, k := range p.Capabilities.ApproverKeys {
		if err := check("capabilities.approver_keys", k, attestation.PurposeApprover); err != nil {
			return err
		}
	}
	if !p.Assurance.AllowUnsignedEvidence && evidence == 0 {
		return fmt.Errorf("signatures.trusted_keys needs at least one key with purpose %q: assurance evidence is only accepted as signed skil evidence from an evidence provider", attestation.PurposeEvidenceProvider)
	}
	return nil
}
