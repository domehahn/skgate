package admission

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/digest"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/semver"
)

const (
	Allow            = "ALLOW"
	Deny             = "DENY"
	ReviewRequired   = "REVIEW_REQUIRED"
	ReassessRequired = "REASSESS_REQUIRED"
)

type RevocationChecker interface {
	IsRevoked(digest, env string) (bool, error)
}

type QuarantineChecker interface {
	IsQuarantined(digest, env string) (bool, error)
}

// TenantRevocationChecker is a RevocationChecker that scopes revocations to a tenant (store.TenantApplies). A checker without it answers for every
// tenant at once, which is fail closed: a revocation of another tenant then also denies.
type TenantRevocationChecker interface {
	IsRevokedFor(digest, env, tenant string) (bool, error)
}

// TenantQuarantineChecker is the tenant-scoped QuarantineChecker (same fail-closed fallback as TenantRevocationChecker).
type TenantQuarantineChecker interface {
	IsQuarantinedFor(digest, env, tenant string) (bool, error)
}

// isRevoked asks the revocation ledger about id (a digest or a key:/evidence:/evaluation:/approval: identifier) for env and tenant.
func (e Evaluator) isRevoked(id, env, tenant string) (bool, error) {
	if t, ok := e.Revocations.(TenantRevocationChecker); ok {
		return t.IsRevokedFor(id, env, tenant)
	}
	return e.Revocations.IsRevoked(id, env)
}

func (e Evaluator) isQuarantined(digest, env, tenant string) (bool, error) {
	if t, ok := e.Quarantines.(TenantQuarantineChecker); ok {
		return t.IsQuarantinedFor(digest, env, tenant)
	}
	return e.Quarantines.IsQuarantined(digest, env)
}

type Evaluator struct {
	Policy      policy.Policy
	Revocations RevocationChecker
	Quarantines QuarantineChecker
	Now         func() time.Time
	Verifier    *attestation.Verifier
	// Signer signs ALLOW decisions (Decision Contract v1). Without one decisions are unsigned and skrun cannot consume them.
	Signer *contract.Signer
	// Production refuses test-only policy switches and refuses to decide without a decision key.
	Production bool
	// DecisionTTL bounds the validity of a decision (default 24h); it never outlives the signed evidence it rests on.
	DecisionTTL time.Duration
	// GateID is the configured identity of this gate (skgate --gate-id). It is signed, with Production, into the Decision Contract v1.1 envelope.
	GateID string
}

// UnnamedGateID is the gate id of a non-production gate that was given none.
const UnnamedGateID = "unnamed-nonproduction-gate"

const inTotoPayloadType = "application/vnd.in-toto+json"

func New(p policy.Policy) Evaluator {
	return Evaluator{
		Policy:   p,
		Now:      time.Now,
		Verifier: attestation.NewVerifier(),
	}
}

func (e Evaluator) WithRevocations(rc RevocationChecker) Evaluator {
	e.Revocations = rc
	return e
}

func (e Evaluator) WithQuarantines(qc QuarantineChecker) Evaluator {
	e.Quarantines = qc
	return e
}

func (e Evaluator) WithSigner(s *contract.Signer) Evaluator {
	e.Signer = s
	return e
}

// WithGateID sets the gate identity signed into v1.1 decisions.
func (e Evaluator) WithGateID(id string) Evaluator {
	e.GateID = id
	return e
}

func (e Evaluator) WithProduction(p bool) Evaluator {
	e.Production = p
	return e
}

// Evaluate decides without a known requester (approvals can then never count).
func (e Evaluator) Evaluate(req EvaluationRequest) Decision { return e.EvaluateAs(req, "") }

// EvaluateAs decides for the authenticated requester. The requester comes from internal/auth, never from the request body.
func (e Evaluator) EvaluateAs(req EvaluationRequest, requester string) Decision {
	now := e.Now().UTC().Truncate(time.Second)
	ttl := e.DecisionTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	d := Decision{
		SchemaVersion: DecisionSchemaVersion,
		DecisionID:    newID(),
		Subject:       req.Subject,
		Environment:   req.Environment,
		Tenant:        req.Tenant,
		PolicyName:    e.Policy.Name,
		PolicyDigest:  policyDigest(e.Policy),
		EvaluatedAt:   now,
		ExpiresAt:     now.Add(ttl),
		Decision:      Allow,
		RequestedBy:   requester,
	}
	deny := func(code, msg string) { d.Decision = Deny; d.Reasons = append(d.Reasons, Reason{code, msg}) }
	review := func(code, msg string) {
		if d.Decision != Deny {
			d.Decision = ReviewRequired
		}
		d.Reasons = append(d.Reasons, Reason{code, msg})
	}
	reassess := func(code, msg string) {
		if d.Decision != Deny && d.Decision != ReviewRequired {
			d.Decision = ReassessRequired
		}
		d.Reasons = append(d.Reasons, Reason{code, msg})
	}

	if err := digest.ValidateSHA256(req.Subject.Digest); err != nil {
		deny("SKGATE-SUBJECT-DIGEST-INVALID", err.Error())
	}
	if req.Evidence.SubjectDigest != req.Subject.Digest {
		deny("SKGATE-EVIDENCE-SUBJECT-MISMATCH", "evidence is not bound to the requested artifact digest")
	}
	if req.ArtifactKind != "" && !policy.ValidArtifactKind(req.ArtifactKind) {
		deny("SKGATE-ARTIFACT-KIND-UNKNOWN", fmt.Sprintf("unknown artifact_kind %q (want %q or %q)", req.ArtifactKind, policy.KindSkill, policy.KindHook))
	}

	// Check Revocation Status - FAIL CLOSED if storage/lookup fails
	if e.Revocations != nil {
		revoked, err := e.isRevoked(req.Subject.Digest, req.Environment, req.Tenant)
		if err != nil {
			deny("SKGATE-REVOCATION-STATE-UNAVAILABLE", fmt.Sprintf("cannot determine revocation status: %v", err))
		} else if revoked {
			deny("SKGATE-DIGEST-REVOKED", "artifact digest has been revoked for this environment")
		}
	}

	// Check Quarantine Status - FAIL CLOSED if storage/lookup fails
	if e.Quarantines != nil {
		quarantined, err := e.isQuarantined(req.Subject.Digest, req.Environment, req.Tenant)
		if err != nil {
			deny("SKGATE-QUARANTINE-STATE-UNAVAILABLE", fmt.Sprintf("cannot determine quarantine status: %v", err))
		} else if quarantined {
			deny("SKGATE-DIGEST-QUARANTINED", "artifact digest is quarantined in this environment")
		}
	}

	if !e.Policy.SupportsEnvironment(req.Environment) {
		deny("SKGATE-ENVIRONMENT-DENIED", "policy does not apply to requested environment")
	}
	// Version contract (skillspec docs/prerelease.md, contract version 1): see VersionDecision. When the signed evidence carries
	// subject.version it must equal req.Subject.Version (SignedVersionDecision, checked with the evidence below).
	if code, why := VersionDecision(req.Subject.Version, req.Environment, e.Production, e.Policy.Assurance.PrereleaseEnvironments); code != "" {
		deny(code, why)
	}
	if e.Production && (e.Policy.Assurance.AllowUnsignedEvidence || e.Signer == nil) {
		deny("SKGATE-PRODUCTION-CONFIG", "production requires signed evidence only and a decision signing key")
	}
	// The production baseline (policy.ProductionBaselineViolations): serve/evaluate --production refuse such a policy at start; a production
	// evaluator that holds one anyway (an embedding that skipped ValidateProduction) denies every request with the rule id (fail closed).
	if e.Production {
		for _, v := range e.Policy.ProductionBaselineViolations() {
			deny(v.Rule, v.Message)
		}
	}

	// Assurance facts: derived from signed evidence, never from the request body.
	var a Assurance
	switch {
	case req.Evidence.SecurityEvidence != nil:
		var code string
		var derr error
		a, code, derr = DeriveAssurance(e.Verifier, *req.Evidence.SecurityEvidence, e.Policy, req.Subject.Digest, req.Environment, req.Tenant, now)
		if derr != nil {
			deny(code, derr.Error())
		} else {
			d.EvidenceSource = "signed"
			if a.SubjectName != "" && a.SubjectName != req.Subject.Name {
				deny("SKGATE-EVIDENCE-SUBJECT-MISMATCH", "the signed evidence names another artifact than the request")
			}
			if code, why := SignedVersionDecision(a.SubjectVersion, req.Subject.Version, e.Policy.Assurance.RequireSignedVersion); code != "" {
				deny(code, why)
			}
			d.EvidenceDigest = a.EvidenceDigest
			d.EvidenceKeyID = a.SignerKeyID
			d.TreeDigest = a.TreeDigest
			// revocation of the signing key or of this very evidence (identifiers in the revocation ledger: "key:<id>", "evidence:<digest>")
			if e.Revocations != nil {
				for _, r := range []struct{ id, code, what string }{{"key:" + a.SignerKeyID, "SKGATE-EVIDENCE-KEY-REVOKED", "the key that signed the evidence"},
					{"evidence:" + a.EvidenceDigest, "SKGATE-EVIDENCE-REVOKED", "this evidence"}} {
					if rv, rerr := e.isRevoked(r.id, req.Environment, req.Tenant); rerr != nil {
						deny("SKGATE-REVOCATION-STATE-UNAVAILABLE", rerr.Error())
					} else if rv {
						deny(r.code, r.what+" has been revoked")
					}
				}
			}
			if bad := claimMismatches(req.Evidence, a); len(bad) > 0 {
				deny("SKGATE-CLAIM-MISMATCH", fmt.Sprintf("request claims differ from the signed evidence: %s", strings.Join(bad, ", ")))
			}
			if a.ExpiresAt.Before(d.ExpiresAt) {
				d.ExpiresAt = a.ExpiresAt
			}
		}
	case e.Policy.Assurance.AllowUnsignedEvidence && !e.Production:
		a = unsignedAssurance(req.Evidence)
		d.EvidenceSource = "unsigned-test"
	default:
		deny("SKGATE-EVIDENCE-UNSIGNED", "assurance evidence must be a signed skil security evidence envelope; request claims are not evidence")
	}
	if !a.Signed && d.EvidenceSource != "unsigned-test" {
		// nothing derived: every assurance check below fails closed on the zero Assurance
		a = Assurance{}
	}
	// Artifact kind (skillspec docs/artifact-kinds.md). It comes from the signed evidence; only the unsigned test path, which never yields a
	// signed decision, takes it from the request. A claim that differs is a DENY in both directions, and a kind the policy does not list is not
	// admitted. Nothing below depends on the kind: a hook passes exactly the checks a skill passes.
	kind := a.ArtifactKind
	if !a.Signed {
		kind = policy.KindSkill
		if d.EvidenceSource == "unsigned-test" && policy.ValidArtifactKind(req.ArtifactKind) {
			kind = req.ArtifactKind
		}
	} else if req.ArtifactKind != "" && req.ArtifactKind != kind {
		deny("SKGATE-ARTIFACT-KIND-MISMATCH", fmt.Sprintf("the request states artifact kind %q, the signed evidence is about a %s package", req.ArtifactKind, kind))
	}
	d.ArtifactKind = wireKind(kind)
	if !e.Policy.AdmitsKind(kind) {
		deny("SKGATE-ARTIFACT-KIND-NOT-ADMITTED", fmt.Sprintf("policy %q does not admit artifacts of kind %q (policy artifact_kinds)", e.Policy.Name, kind))
	}
	if a.Provider != e.Policy.Assurance.Provider {
		deny("SKGATE-ASSURANCE-PROVIDER", "required assurance provider is missing")
	}
	minv, _ := semver.Parse(e.Policy.Assurance.MinimumVersion)
	gotv, err := semver.Parse(a.ProviderVersion)
	if err != nil || semver.Compare(gotv, minv) < 0 {
		reassess("SKGATE-ASSURANCE-VERSION", fmt.Sprintf("assurance provider must be >= %s", e.Policy.Assurance.MinimumVersion))
	}
	if e.Policy.Assurance.RequireComplete && !a.Complete {
		deny("SKGATE-ASSURANCE-INCOMPLETE", "required assurance evidence is incomplete")
	}
	if e.Policy.Assurance.RequireEvaluation || req.Evidence.VerifiedEvaluation != nil {
		switch {
		case req.Evidence.VerifiedEvaluation == nil:
			deny("SKGATE-EVALUATION-MISSING", "policy requires a signed verified evaluation (skeval, key purpose evaluation-verifier); none was presented")
		case !a.Signed:
			deny("SKGATE-EVALUATION-UNBOUND", "a verified evaluation counts only together with valid signed evidence that carries the tree digest")
		default:
			// Production (skgate serve --production, or an environment named production/prod) never admits on a purely scripted evaluation, and
			// outside production only the explicitly configured "dev" environment does (D7).
			productionGate := e.Production || policy.IsProductionEnvironment(req.Environment)
			res, code, derr := DeriveEvaluation(e.Verifier, *req.Evidence.VerifiedEvaluation, e.Policy, req.Subject.Digest, a.TreeDigest, a.SubjectName, req.Environment, req.Tenant, now)
			// a mismatch between the evidence and the record is a denial of its own; the verdict the record derives is still reported next to it
			if derr == nil && a.SemanticallyChecked && a.EvaluationCheck != res.Check {
				deny("SKGATE-EVALUATION-CHECK-MISMATCH", "the evidence states its evaluation check as "+a.EvaluationCheck+" but the verified evaluation derives "+res.Check)
			} else if derr == nil && a.SemanticallyChecked && res.Check == EvaluationExecuted && a.EvaluationResultDigest != res.RecordDigest {
				deny("SKGATE-EVALUATION-CHECK-MISMATCH", "the evaluation check of the evidence is not about this verified evaluation (record digest differs)")
			}
			// Production rule for the ADP agent harness: model_mode "provider" alone proves only that SOME endpoint answered (a mocked model API
			// would too). It counts only with a pinned driver, model calls attested by authorized keys for an authorized provider configuration, and
			// an allowed runner key. Outside production nothing of this applies.
			var adpDenials []Reason
			if derr == nil && productionGate && res.HarnessAdapter == ADPHarnessAdapter && res.ModelMode == ProviderModelMode && res.Bridge == ADPHarnessBridge {
				adpDenials = adpHarnessProductionDenials(e.Policy.Evaluation, res)
			}
			switch {
			case derr != nil:
				deny(code, derr.Error())
			case derr == nil && e.Revocations != nil && evaluationRevoked(e, res, req.Environment, req.Tenant):
				deny("SKGATE-EVALUATION-REVOKED", "the verified evaluation or the key that signed it has been revoked")
			case derr == nil && res.HarnessAdapter != ScriptedHarnessAdapter && res.HarnessAdapter != ADPHarnessAdapter &&
				!(res.HarnessAdapter == StandInHarnessAdapter && slices.Contains(e.Policy.Assurance.StandInEnvironments, req.Environment)):
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-STAND-IN", "the evaluation was driven by harness adapter \""+res.HarnessAdapter+"\", neither the ADP agent harness nor the scripted harness: stand-in evaluations never count for this environment")
			case derr == nil && res.HarnessAdapter == ADPHarnessAdapter && res.ModelMode != ProviderModelMode:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-PROVIDER-MODEL-REQUIRED", "an adp-harness evaluation counts only with a real provider model (model_mode \"provider\"), it says \""+res.ModelMode+"\"")
			case derr == nil && res.HarnessAdapter == ScriptedHarnessAdapter && (productionGate || !e.Policy.AcceptsScriptedEvaluation(req.Environment)):
				// Decision D7: a scripted (model-less) evaluation is admission evidence only in the explicitly configured "dev" environment of a
				// non-production server. Staging and every other environment need the ADP agent harness with a real model.
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-SCRIPTED-ONLY", "the evaluation is purely scripted (harness adapter skeval-scripted): it counts only in the explicitly configured \"dev\" environment (policy assurance.scripted_evaluation_environments, never in production); environment \""+req.Environment+"\" needs an evaluation by the ADP agent harness with a real model (adp-harness, model_mode provider)")
			case derr == nil && res.HarnessAdapter == ADPHarnessAdapter && res.Bridge != ADPHarnessBridge:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-NON-NATIVE", "an adp-harness evaluation must name the bridge "+ADPHarnessBridge+", it names "+res.Bridge)
			case derr == nil && res.HarnessAdapter != ADPHarnessAdapter && res.Bridge != NativeEvaluationBridge:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-NON-NATIVE", "the evaluation did not run in skrun's native evaluation mode (bridge "+res.Bridge+"): only native evaluations count")
			case len(adpDenials) > 0:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				for _, r := range adpDenials {
					deny(r.Code, r.Message)
				}
			case res.Check == EvaluationSkipped:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-INCOMPLETE", "the verified evaluation did not execute every required case with sufficient coverage")
			case res.Check == EvaluationFailed:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-FAILED", "the verified evaluation is complete and negative: the skill did not pass its evaluation")
			default:
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
			}
			// The evaluation must be of a REVIEWED specification: a production gate counts only a Verified Evaluation whose (spec, suite) digest pair is
			// pinned in policy.evaluation.pinned_specs. A passing run of some other (e.g. trivial) specification proves nothing about this policy version.
			if derr == nil && productionGate && !specPinned(e.Policy.Evaluation, res) {
				d.EvaluationCheck, d.EvaluationRecordDigest = res.Check, res.RecordDigest
				deny("SKGATE-EVALUATION-SPEC-NOT-PINNED", "the verified evaluation ran specification "+res.SpecDigest+" (suite "+res.SuiteDigest+"), which is not pinned in policy evaluation.pinned_specs")
			}
		}
	}
	// require_complete counts only a DERIVED completeness: evidence without the skil pipeline members (checks, findings, pipeline profile) states
	// `complete` without anything skgate can re-check, so it never satisfies require_complete (and production always requires it).
	if a.Signed && !a.SemanticallyChecked && (e.Policy.Assurance.RequireComplete || e.Production) {
		deny("SKGATE-EVIDENCE-PIPELINE-REQUIRED", "the signed evidence carries no skil evidence-pipeline members (checks, findings, pipeline profile): its completeness cannot be re-derived, so it cannot satisfy require_complete")
	}
	if e.Policy.Assurance.RequireSBOM && a.SBOMDigest == "" {
		deny("SKGATE-EVIDENCE-SBOM-MISSING", "policy requires the signed evidence to carry a per-skill SBOM (skil sbom member, format "+SkillBOMFormat+") bound to the package and tree digest")
	}
	if e.Policy.Assurance.RequireTreeDigest && a.TreeDigest == "" {
		deny("SKGATE-EVIDENCE-TREE-DIGEST-MISSING", "policy requires the signed evidence to carry subject.tree_digest (the digest of the unpacked package skrun binds)")
	}
	switch {
	case a.Passed:
	case a.ReviewOnly && e.Policy.Assurance.ReviewRequiresApproval:
		// A REVIEW verdict is not an ALLOW. It becomes one only through a signed approval of the capability accept-review-verdict that is bound to
		// this digest, environment and policy digest, is unexpired, and was not signed by the requester.
		approved := false
		var attempted []string // approvals that claim to accept the review verdict but do not verify
		for _, rec := range req.ApprovalRecords {
			err := e.useApproval(&d, rec, req, policy.ReviewApprovalCapability, requester, now)
			if errors.Is(err, errApprovalRevoked) {
				deny("SKGATE-APPROVAL-REVOKED", "the presented approval for "+policy.ReviewApprovalCapability+" has been revoked")
			}
			if err == nil {
				approved = true
				break
			}
			if claimsCapability(rec, policy.ReviewApprovalCapability) {
				attempted = append(attempted, err.Error())
			}
		}
		switch {
		case approved:
		case len(attempted) > 0:
			// An approval for the review verdict was presented and is invalid (self-approval, wrong digest/environment/policy, expired, untrusted
			// signer): that is a refused attempt, not a missing approval.
			deny("SKGATE-REVIEW-APPROVAL-INVALID", "the presented approval for "+policy.ReviewApprovalCapability+" is not valid: "+strings.Join(attempted, "; "))
		default:
			review("SKGATE-REVIEW-APPROVAL-REQUIRED", "the evidence verdict is REVIEW: a signed approval by a trusted approver is required for capability "+policy.ReviewApprovalCapability)
		}
	default:
		deny("SKGATE-ASSURANCE-FAILED", "assurance evidence did not pass")
	}
	if e.Policy.Assurance.MaximumAge != "" {
		maxAge, _ := time.ParseDuration(e.Policy.Assurance.MaximumAge)
		if a.IssuedAt.IsZero() || now.Sub(a.IssuedAt) > maxAge {
			reassess("SKGATE-ASSURANCE-STALE", "assurance evidence is older than policy allows")
		}
	}

	// Signature verification: Require real cryptographic evidence payloads inside trust boundary
	if e.Policy.Signatures.Required {
		if req.Evidence.SigstoreBundle != nil {
			if err := e.Verifier.VerifySigstore(*req.Evidence.SigstoreBundle, req.Subject.Digest, e.Policy.Signatures.TrustedIdentities); err != nil {
				deny("SKGATE-SIGSTORE-INVALID", err.Error())
			}
		} else if req.Evidence.DSSEEnvelope != nil {
			res, err := e.Verifier.VerifyDSSEFor(*req.Evidence.DSSEEnvelope, e.Policy.Signatures.TrustedKeys, attestation.KeyUse{Purpose: attestation.PurposeBuilder, Environment: req.Environment, Tenant: req.Tenant}, inTotoPayloadType, e.Policy.Signatures.Threshold, now)
			if err == nil {
				err = attestation.StatementSubjectDigest(res.Payload, req.Subject.Digest) // a valid signature for another artifact is not evidence for this one
			}
			if err != nil {
				deny("SKGATE-DSSE-INVALID", err.Error())
			}
		} else {
			deny("SKGATE-SIGNATURE-UNVERIFIED", "signature verification requires valid cryptographic payload (SigstoreBundle or DSSEEnvelope)")
		}
	}

	// Provenance verification: Require real cryptographic attestation payloads inside trust boundary
	if e.Policy.Provenance.Required {
		if req.Evidence.GitHubAttestation != nil {
			if err := e.Verifier.VerifyGitHubAttestation(*req.Evidence.GitHubAttestation, req.Subject.Digest, e.Policy.Provenance.TrustedBuilders); err != nil {
				deny("SKGATE-PROVENANCE-INVALID", err.Error())
			}
		} else if req.Evidence.DSSEEnvelope != nil {
			// DSSE in-toto provenance: signed by a trusted key, of the in-toto type, about exactly this artifact. A payloadType alone proves nothing.
			res, err := e.Verifier.VerifyDSSEFor(*req.Evidence.DSSEEnvelope, e.Policy.Signatures.TrustedKeys, attestation.KeyUse{Purpose: attestation.PurposeBuilder, Environment: req.Environment, Tenant: req.Tenant}, inTotoPayloadType, e.Policy.Signatures.Threshold, now)
			if err == nil {
				err = attestation.StatementSubjectDigest(res.Payload, req.Subject.Digest)
			}
			if err != nil {
				deny("SKGATE-PROVENANCE-INVALID", err.Error())
			}
		} else {
			deny("SKGATE-PROVENANCE-UNVERIFIED", "provenance verification requires valid cryptographic attestation payload (GitHubAttestation or DSSEEnvelope)")
		}
	}

	if riskRank(a.Risk) > riskRank(e.Policy.Risk.Maximum) {
		deny("SKGATE-RISK-TOO-HIGH", fmt.Sprintf("risk %s exceeds maximum %s", a.Risk, e.Policy.Risk.Maximum))
	}
	for _, cap := range a.Capabilities {
		if slices.Contains(e.Policy.Capabilities.Deny, cap) {
			deny("SKGATE-CAPABILITY-DENIED", "capability denied by policy: "+cap)
		}
		if slices.Contains(e.Policy.Capabilities.ApprovalRequired, cap) {
			approved := false
			for _, rec := range req.ApprovalRecords {
				err := e.useApproval(&d, rec, req, cap, requester, now)
				if err == nil {
					approved = true
					break
				}
				if errors.Is(err, errApprovalRevoked) {
					deny("SKGATE-APPROVAL-REVOKED", "the presented approval for capability "+cap+" has been revoked")
				}
			}
			if !approved {
				review("SKGATE-APPROVAL-REQUIRED", "a signed approval by a trusted approver is required for capability: "+cap)
			}
		}
	}
	if d.Decision == Allow {
		d.RuntimePolicy = &RuntimePolicy{
			SchemaVersion:   "1.0.0",
			ArtifactDigest:  req.Subject.Digest,
			DecisionID:      d.DecisionID,
			Environment:     req.Environment,
			PolicyDigest:    d.PolicyDigest,
			IssuedAt:        now,
			ExpiresAt:       d.ExpiresAt,
			AllowedCommands: append([]string(nil), e.Policy.Runtime.AllowedCommands...),
			Filesystem: FilesystemConstraints{
				AllowWrite: e.Policy.Runtime.AllowWorkspaceWrite,
			},
			Network: NetworkConstraints{
				AllowNetwork: e.Policy.Runtime.AllowNetwork,
			},
			AllowedSecrets: append([]string(nil), e.Policy.Runtime.AllowedSecrets...),
			ResourceLimits: ResourceLimits{
				TimeoutSeconds: e.Policy.Runtime.TimeoutSeconds,
				MaxOutputBytes: e.Policy.Runtime.MaxOutputBytes,
			},
		}
	}
	if d.Decision == Allow && a.Signed && e.Signer != nil {
		// The digest skrun binds is the unpacked-package tree digest when the signed evidence carries one; the package (archive) digest then
		// travels as package_digest. Revocation and status stay keyed by the package digest (decision subject).
		boundDigest, packageDigest := d.Subject.Digest, ""
		if a.TreeDigest != "" {
			boundDigest, packageDigest = a.TreeDigest, d.Subject.Digest
		}
		payload := contract.Payload{
			DecisionID:     d.DecisionID,
			Decision:       d.Decision,
			Environment:    d.Environment,
			Tenant:         d.Tenant,
			ArtifactDigest: boundDigest,
			PackageDigest:  packageDigest,
			ArtifactKind:   d.ArtifactKind,
			PolicyName:     d.PolicyName,
			PolicyDigest:   d.PolicyDigest,
			EvidenceDigest: d.EvidenceDigest,
			IssuedAt:       d.EvaluatedAt.Format(time.RFC3339),
			ExpiresAt:      d.ExpiresAt.Format(time.RFC3339),
			RuntimePolicy: contract.RuntimePolicy{
				SchemaVersion:       contract.RuntimePolicySchema,
				ArtifactDigest:      boundDigest,
				AllowedCommands:     append([]string{}, e.Policy.Runtime.AllowedCommands...),
				AllowedSecrets:      append([]string{}, e.Policy.Runtime.AllowedSecrets...),
				AllowWorkspaceWrite: e.Policy.Runtime.AllowWorkspaceWrite,
				AllowNetwork:        e.Policy.Runtime.AllowNetwork,
				TimeoutSeconds:      e.Policy.Runtime.TimeoutSeconds,
				MaxOutputBytes:      e.Policy.Runtime.MaxOutputBytes,
			},
		}
		env, err := e.Signer.Sign(payload)
		var env11 attestation.DSSEEnvelope
		if err == nil {
			// The same decision in Decision Contract v1.1: production mode, gate id and key custody are signed with it (E07-R036).
			gate := e.GateID
			if gate == "" {
				gate = UnnamedGateID
			}
			env11, err = e.Signer.SignV11(payload, e.Production, gate)
		}
		if err != nil {
			d.Decision = Deny
			d.RuntimePolicy = nil
			d.Reasons = append(d.Reasons, Reason{"SKGATE-DECISION-SIGN-FAILED", err.Error()})
		} else {
			d.SignedDecision = &env
			d.SignedDecisionV11 = &env11
			d.Issuer = e.Signer.Issuer()
			d.KeyID = e.Signer.KeyID()
		}
	}
	if len(d.Reasons) == 0 {
		d.Reasons = []Reason{{Code: "SKGATE-ALLOW", Message: "all admission requirements satisfied"}}
	}
	return d
}

func riskRank(s string) int { return policy.RiskRank(s) }

func newID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("decision-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// PolicyDigest is the digest a decision records for the policy it was made under.
func PolicyDigest(p policy.Policy) string { return policyDigest(p) }

func policyDigest(p policy.Policy) string {
	b, _ := json.Marshal(p)
	return digest.Bytes(b)
}

// claimsCapability peeks at an (as yet unverified) approval payload to tell whether it is an attempt to approve capability. It is used only to
// classify a failed approval as an invalid attempt; it never grants anything.
func claimsCapability(env attestation.DSSEEnvelope, capability string) bool {
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return false
	}
	var p struct {
		Capability string `json:"capability"`
	}
	return json.Unmarshal(raw, &p) == nil && p.Capability == capability
}

// evaluationRevoked reports a revoked evaluation-verifier key or verified evaluation (ledger identifiers "key:<id>" and "evaluation:<record digest>").
// A ledger that cannot answer counts as revoked (fail closed).
func evaluationRevoked(e Evaluator, res EvaluationResult, env, tenant string) bool {
	for _, id := range []string{"key:" + res.SignerKeyID, "evaluation:" + res.RecordDigest} {
		if rv, err := e.isRevoked(id, env, tenant); err != nil || rv {
			return true
		}
	}
	return false
}

// specPinned reports whether the (spec, suite) digest pair of a verified evaluation is one of the policy's pinned, reviewed specifications. A policy
// without an evaluation block pins nothing (fail closed).
func specPinned(ev *policy.EvaluationPolicy, res EvaluationResult) bool {
	if ev == nil || res.SpecDigest == "" || res.SuiteDigest == "" {
		return false
	}
	return slices.ContainsFunc(ev.PinnedSpecs, func(ps policy.PinnedSpec) bool {
		return ps.SpecDigest == res.SpecDigest && ps.SuiteDigest == res.SuiteDigest
	})
}

// adpHarnessProductionDenials applies the model-call attestation rules (agentic-delivery-platform docs/architecture/model-call-attestation.md,
// section 4) to an adp-harness provider-model evaluation at a production gate. Every violated rule is reported; a policy without the relevant block
// authorizes nothing (fail closed). It never relaxes another rule: it is only called for an evaluation that passed every earlier check.
func adpHarnessProductionDenials(ev *policy.EvaluationPolicy, res EvaluationResult) []Reason {
	var out []Reason
	var drivers, runners []string
	var att *policy.ModelAttestationPolicy
	if ev != nil {
		runners = ev.RunnerKeys
		if ev.ADPHarness != nil {
			drivers = ev.ADPHarness.DriverDigests
		}
		if ev.ProviderModel != nil {
			att = ev.ProviderModel.Attestation
		}
	}
	if res.DriverDigest == "" || !slices.Contains(drivers, res.DriverDigest) {
		out = append(out, Reason{"SKGATE-EVALUATION-DRIVER-NOT-PINNED", "the adp-harness driver digest \"" + res.DriverDigest + "\" is not pinned in policy evaluation.adp_harness.driver_digests"})
	}
	b := res.ModelBinding
	switch {
	case b == nil:
		out = append(out, Reason{"SKGATE-EVALUATION-MODEL-UNATTESTED", "the evaluation carries no model_binding: model_mode provider without attested model calls (e.g. a mocked model API) never counts for production"})
	case b.Calls <= 0 || len(b.AttestationKeyIDs) == 0:
		// The Verified Evaluation carries no model request count of its own; skeval's verifier already requires len(calls) == Model.Requests.
		out = append(out, Reason{"SKGATE-EVALUATION-MODEL-UNATTESTED", fmt.Sprintf("the model_binding attests %d model calls with %d attestation keys: a production evaluation needs attested model calls", b.Calls, len(b.AttestationKeyIDs))})
	default:
		var why []string
		if att == nil {
			why = append(why, "the policy authorizes no model-call attestation (evaluation.provider_model.attestation is absent)")
		} else {
			for _, id := range b.AttestationKeyIDs {
				if !slices.Contains(att.KeyIDs, id) {
					why = append(why, "attestation key "+id+" is not in evaluation.provider_model.attestation.key_ids")
				}
			}
			if !slices.ContainsFunc(att.Providers, func(p policy.AttestedProvider) bool {
				return p.Authorizes(b.Provider, b.Host, b.Project, b.ModelRef, b.RegistryDigest)
			}) {
				why = append(why, fmt.Sprintf("provider %q host %q project %q model_ref %q registry_digest %q matches no evaluation.provider_model.attestation.providers entry",
					b.Provider, b.Host, b.Project, b.ModelRef, b.RegistryDigest))
			}
		}
		if len(why) > 0 {
			out = append(out, Reason{"SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED", strings.Join(why, "; ")})
		}
	}
	if res.RunnerKeyID == "" || !slices.Contains(runners, res.RunnerKeyID) {
		out = append(out, Reason{"SKGATE-EVALUATION-RUNNER-NOT-ALLOWED", "the evaluation runner key \"" + res.RunnerKeyID + "\" is not in policy evaluation.runner_keys"})
	}
	return out
}

// useApproval verifies an approval (verifyApproval) and then refuses it when the revocation ledger holds "approval:<ApprovalDigest>" or the
// "key:<id>" of the approver key that signed it (a ledger that cannot answer refuses it too: fail closed). An approval that is used is recorded in
// the decision (ApprovalDigests, ApproverKeyIDs), so that a later revocation also invalidates the decision at status, authorization and consume.
func (e Evaluator) useApproval(d *Decision, rec attestation.DSSEEnvelope, req EvaluationRequest, capability, requester string, now time.Time) error {
	keyID, err := verifyApproval(e.Verifier, rec, e.Policy, d.PolicyDigest, req.Subject.Digest, req.Environment, req.Tenant, capability, requester, now)
	if err != nil {
		return err
	}
	dig, err := ApprovalDigest(rec)
	if err != nil {
		return err
	}
	if e.Revocations != nil {
		for _, id := range []string{ApprovalRevocationPrefix + dig, "key:" + keyID} {
			rv, rerr := e.isRevoked(id, req.Environment, req.Tenant)
			if rerr != nil {
				return fmt.Errorf("%w: revocation state unavailable: %v", errApprovalRevoked, rerr)
			}
			if rv {
				return errApprovalRevoked
			}
		}
	}
	if !slices.Contains(d.ApprovalDigests, dig) {
		d.ApprovalDigests = append(d.ApprovalDigests, dig)
	}
	if !slices.Contains(d.ApproverKeyIDs, keyID) {
		d.ApproverKeyIDs = append(d.ApproverKeyIDs, keyID)
	}
	return nil
}
