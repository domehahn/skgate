package admission

import (
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

const DecisionSchemaVersion = "1.0.0"

type EvidenceStatus string

const (
	EvidencePass       EvidenceStatus = "PASS"
	EvidenceFail       EvidenceStatus = "FAIL"
	EvidenceUnknown    EvidenceStatus = "UNKNOWN"
	EvidenceIncomplete EvidenceStatus = "INCOMPLETE"
	EvidenceStale      EvidenceStatus = "STALE"
)

type ArtifactSubject struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// Evidence is what the caller submits. The assurance facts (passed, complete, risk, capabilities, provider, provider version, completion time)
// are NOT taken from it: they are derived from SecurityEvidence, a DSSE envelope signed by a key of the policy (see DeriveAssurance). The
// claim fields below exist only so a caller that states them is checked: a claim that differs from the derived value is a DENY.
type Evidence struct {
	SchemaVersion string `json:"schema_version,omitempty"`
	SubjectDigest string `json:"subject_digest"`

	// SecurityEvidence is the signed skil SecurityEvidenceV1 envelope (payloadType application/vnd.skil.security-evidence.v1+json).
	SecurityEvidence *attestation.DSSEEnvelope `json:"security_evidence,omitempty"`

	// VerifiedEvaluation is skeval's Verified Evaluation, a DSSE envelope (payloadType application/vnd.skeval.verified-evaluation.v1+json) signed by a
	// key with purpose evaluation-verifier. It is the only accepted form of an evaluation result and is required when
	// policy.assurance.require_evaluation is set. skgate re-derives the `evaluation` check from it; a claim never counts.
	VerifiedEvaluation *attestation.DSSEEnvelope `json:"verified_evaluation,omitempty"`

	// Claims (must equal the derived values when present; ignored otherwise). Only with policy.assurance.allow_unsigned_evidence (tests)
	// are they the source of the values.
	Provider        string     `json:"provider,omitempty"`
	ProviderVersion string     `json:"provider_version,omitempty"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
	Complete        *bool      `json:"complete,omitempty"`
	Passed          *bool      `json:"passed,omitempty"`
	Risk            string     `json:"risk,omitempty"`
	Capabilities    []string   `json:"capabilities,omitempty"`

	// Independent cryptographic evidence for the signature and provenance requirements of the policy.
	DSSEEnvelope      *attestation.DSSEEnvelope      `json:"dsse_envelope,omitempty"`
	SigstoreBundle    *attestation.SigstoreBundle    `json:"sigstore_bundle,omitempty"`
	GitHubAttestation *attestation.GitHubAttestation `json:"github_attestation,omitempty"`
}

// Ptr returns a pointer to v (for the optional claim fields).
func Ptr[T any](v T) *T { return &v }

type EvaluationRequest struct {
	Subject     ArtifactSubject `json:"subject"`
	Environment string          `json:"environment"`
	// Tenant is asserted by the authenticated requester (never by the artifact or its evidence). It scopes key authority and is signed into the decision.
	Tenant   string   `json:"tenant,omitempty"`
	Evidence Evidence `json:"evidence"`
	// ArtifactKind is a CLAIM of the requester ("skill" or "hook"). The kind of the artifact is derived from the signed evidence
	// (subject.artifact_type); a claim that differs from it is a DENY, and an absent claim is not a mismatch.
	ArtifactKind string `json:"artifact_kind,omitempty"`
	// ApprovalRecords are signed approvals (DSSE, payloadType ApprovalPayloadType) by approver keys of the policy. There is no
	// unsigned approval list: a string in the request never approves anything.
	ApprovalRecords []attestation.DSSEEnvelope `json:"approval_records,omitempty"`
}

type EgressRule struct {
	Domain string `json:"domain"`
	Port   int    `json:"port"`
}

type FilesystemConstraints struct {
	AllowWrite   bool     `json:"allow_write"`
	AllowedPaths []string `json:"allowed_paths,omitempty"`
}

type NetworkConstraints struct {
	AllowNetwork  bool         `json:"allow_network"`
	AllowedEgress []EgressRule `json:"allowed_egress,omitempty"`
}

type ResourceLimits struct {
	MaxMemoryMB    int64   `json:"max_memory_mb"`
	MaxCPUs        float64 `json:"max_cpus"`
	MaxPIDs        int     `json:"max_pids"`
	MaxFDs         int     `json:"max_fds"`
	TimeoutSeconds int     `json:"timeout_seconds"`
	MaxOutputBytes int64   `json:"max_output_bytes"`
}

type RuntimePolicy struct {
	SchemaVersion     string                `json:"schema_version"`
	ArtifactDigest    string                `json:"artifact_digest"`
	DecisionID        string                `json:"decision_id"`
	Environment       string                `json:"environment"`
	PolicyDigest      string                `json:"policy_digest"`
	IssuedAt          time.Time             `json:"issued_at"`
	ExpiresAt         time.Time             `json:"expires_at"`
	AllowedCommands   []string              `json:"allowed_commands"`
	Filesystem        FilesystemConstraints `json:"filesystem"`
	Network           NetworkConstraints    `json:"network"`
	AllowedSecrets    []string              `json:"allowed_secrets"`
	AllowedTools      []string              `json:"allowed_tools"`
	AllowedMCPServers []string              `json:"allowed_mcp_servers"`
	ResourceLimits    ResourceLimits        `json:"resource_limits"`
}

type Reason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Decision struct {
	SchemaVersion  string          `json:"schema_version"`
	DecisionID     string          `json:"decision_id"`
	Decision       string          `json:"decision"`
	Subject        ArtifactSubject `json:"subject"`
	Environment    string          `json:"environment"`
	Tenant         string          `json:"tenant,omitempty"`
	PolicyName     string          `json:"policy_name"`
	PolicyDigest   string          `json:"policy_digest"`
	EvidenceDigest string          `json:"evidence_digest,omitempty"`
	// TreeDigest is the signed subject.tree_digest the decision's artifact_digest carries (empty when the evidence has none).
	TreeDigest string `json:"tree_digest,omitempty"`
	// ArtifactKind is the kind of the admitted artifact as the signed evidence states it: "hook" for a hook package, EMPTY for a skill (the member
	// is omitted, so the decision of a skill is unchanged for every existing consumer). Use Kind() to read it. An execution authorization is
	// issued only for the use that matches it.
	ArtifactKind string    `json:"artifact_kind,omitempty"`
	EvaluatedAt  time.Time `json:"evaluated_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Issuer       string    `json:"issuer,omitempty"`
	KeyID        string    `json:"key_id,omitempty"`
	// RequestedBy is the authenticated identity that asked for the decision (never taken from the request body).
	RequestedBy string `json:"requested_by,omitempty"`
	// EvidenceSource is "signed" (derived from verified signed evidence) or "unsigned-test" (policy.assurance.allow_unsigned_evidence).
	EvidenceSource string `json:"evidence_source,omitempty"`
	// EvaluationCheck is the `evaluation` check skgate derived from a verified evaluation (executed, failed, skipped); empty when none was presented.
	EvaluationCheck string `json:"evaluation_check,omitempty"`
	// EvaluationRecordDigest is the record digest of that verified evaluation, kept for audit.
	EvaluationRecordDigest string `json:"evaluation_record_digest,omitempty"`
	// ApprovalDigests are the ApprovalDigest of every signed approval this decision relied on, ApproverKeyIDs the keys that signed them. Revoking
	// "approval:<digest>" or "key:<id>" later invalidates the decision (status revoked, no execution authorization, no consume).
	ApprovalDigests []string `json:"approval_digests,omitempty"`
	ApproverKeyIDs  []string `json:"approver_key_ids,omitempty"`
	// EvidenceKeyID is the trusted key that signed the evidence the decision rests on: revoking the key (revocation "key:<id>") or the evidence
	// (revocation "evidence:<digest>") invalidates the decision, its execution authorizations and, through the status answer, runs in flight.
	EvidenceKeyID string `json:"evidence_key_id,omitempty"`
	// SignedDecision is the Decision Contract v1 envelope (docs/DECISION_CONTRACT.md). Present only on ALLOW decisions made from signed
	// evidence by a server that holds a decision key; this is what skrun verifies.
	SignedDecision *attestation.DSSEEnvelope `json:"signed_decision,omitempty"`
	// SignedDecisionV11 is the same ALLOW in Decision Contract v1.1 (payload type application/vnd.skgate.decision.v1.1+json): the v1 members plus
	// production, gate_id and key_custody, so a consumer can refuse a decision of a non-production gate. Present exactly when SignedDecision is.
	SignedDecisionV11 *attestation.DSSEEnvelope `json:"signed_decision_v1_1,omitempty"`
	Reasons           []Reason                  `json:"reasons"`
	RuntimePolicy     *RuntimePolicy            `json:"runtime_policy,omitempty"`
}

// Kind is the artifact kind of the decision: policy.KindHook for a hook package, policy.KindSkill otherwise (a decision without the member is
// about a skill).
func (d Decision) Kind() string { return NormalizeKind(d.ArtifactKind) }
