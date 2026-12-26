package admission

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/digest"
	"github.com/domehahn/skgate/internal/policy"
)

// SecurityEvidencePayloadType is the DSSE payloadType of skil's SecurityEvidenceV1 (skil internal/evidence/v1.go).
const SecurityEvidencePayloadType = "application/vnd.skil.security-evidence.v1+json"

const securityEvidenceSchema = "1.0"

// evidenceClockSkew is how far into the future an issued_at may lie before the evidence is refused.
const evidenceClockSkew = 5 * time.Minute

// SecurityEvidenceV1 mirrors the fields of skil's evidence.SecurityEvidenceV1 that skgate consumes. Unknown fields are tolerated (they are
// signed, but carry no meaning here); duplicate members are not.
type SecurityEvidenceV1 struct {
	SchemaVersion   string `json:"schema_version"`
	Provider        string `json:"provider"`
	ProviderVersion string `json:"provider_version"`
	Subject         struct {
		Digest string `json:"digest"`
		Name   string `json:"name"`
		// ArtifactType is the kind of package skil scanned ("skill-package", "hook-package"), signed with the rest of the payload: the artifact
		// kind of the decision is derived from it (KindFromArtifactType), never from the request.
		ArtifactType string `json:"artifact_type,omitempty"`
		// Version is the package version (SemVer 2.0.0) as skil read it from the package manifest, signed with the rest of the payload: the
		// pre-release decision uses it instead of the request body when present.
		Version string `json:"version,omitempty"`
		// TreeDigest is the digest of the UNPACKED package in skrun's directory-digest framing, signed with the rest of the payload (S-18).
		TreeDigest string `json:"tree_digest,omitempty"`
	} `json:"subject"`
	Scan struct {
		Status        string `json:"status"`
		Verdict       string `json:"verdict"`
		CriticalCount int    `json:"critical_count"`
		HighCount     int    `json:"high_count"`
		MediumCount   int    `json:"medium_count"`
		LowCount      int    `json:"low_count"`
	} `json:"scan"`
	Assurance struct {
		ClosureState string `json:"closure_state"`
	} `json:"assurance"`
	Capabilities []string `json:"capabilities"`
	Complete     bool     `json:"complete"`
	// The pipeline members (skil evidence-pipeline/v1) that skgate re-checks semantically; absent in legacy evidence.
	Checks []struct {
		ID           string `json:"id"`
		Required     bool   `json:"required"`
		Outcome      string `json:"outcome"`
		ResultDigest string `json:"result_digest"`
	} `json:"checks,omitempty"`
	Findings []struct {
		Severity   string `json:"severity"`
		Suppressed bool   `json:"suppressed"`
	} `json:"findings,omitempty"`
	Pipeline *struct {
		Profile       string `json:"profile"`
		PolicyVersion string `json:"policy_version"`
		SignerKeyID   string `json:"signer_key_id"`
	} `json:"pipeline,omitempty"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	EvidenceDigest string    `json:"evidence_digest"`
	// SBOM is skil's per-skill bill of materials (format skil.skill-bom/v1), kept raw so that its bom_digest can be recomputed over exactly the
	// signed members (VerifySBOM).
	SBOM json.RawMessage `json:"sbom,omitempty"`
}

// SkillBOMFormat is the only SBOM format skgate accepts (skil internal/evidence/declaration.go SkillBOMFormatV1).
const SkillBOMFormat = "skil.skill-bom/v1"

// maxSBOMFiles bounds the file list of an SBOM (skil's own tree limits are lower).
const maxSBOMFiles = 20000

// VerifySBOM checks the signed SBOM member of skil evidence and returns its bom_digest. The SBOM must be in format skil.skill-bom/v1, name exactly
// the evidence subject (package digest) and the signed subject.tree_digest, list every file once, sorted, with a sha256 each, and carry a
// bom_digest that is the sha256 of its canonical JSON (sorted keys) with bom_digest set to "" (skil SkillBOMV1.ComputeDigest). A contradiction is a
// refusal whoever signed it: the signature proves who said it, not that it is consistent.
func VerifySBOM(raw json.RawMessage, packageDigest, treeDigest string) (string, error) {
	if err := attestation.RejectDuplicateKeys(raw); err != nil {
		return "", err
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil || generic == nil {
		return "", errors.New("sbom is not a JSON object")
	}
	var b struct {
		Format        string `json:"format"`
		PackageDigest string `json:"package_digest"`
		TreeDigest    string `json:"tree_digest"`
		Files         []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		BOMDigest string `json:"bom_digest"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return "", fmt.Errorf("sbom: %w", err)
	}
	switch {
	case b.Format != SkillBOMFormat:
		return "", fmt.Errorf("unsupported sbom format %q (want %s)", b.Format, SkillBOMFormat)
	case b.PackageDigest != packageDigest:
		return "", errors.New("the sbom is about another package digest than the evidence subject")
	case treeDigest == "" || b.TreeDigest != treeDigest:
		return "", errors.New("the sbom is not bound to the signed subject.tree_digest")
	case len(b.Files) == 0 || len(b.Files) > maxSBOMFiles:
		return "", fmt.Errorf("the sbom lists %d files (1..%d required)", len(b.Files), maxSBOMFiles)
	case digest.ValidateSHA256(b.BOMDigest) != nil:
		return "", errors.New("sbom bom_digest must be sha256:<64 hex>")
	}
	for i, f := range b.Files {
		if f.Path == "" || !hex64.MatchString(f.SHA256) || (i > 0 && b.Files[i-1].Path >= f.Path) {
			return "", errors.New("sbom files must be sorted, unique, with a sha256 (64 lowercase hex) each")
		}
	}
	generic["bom_digest"] = ""
	canon, err := json.Marshal(generic)
	if err != nil {
		return "", err
	}
	if got := digest.Bytes(canon); got != b.BOMDigest {
		return "", errors.New("sbom bom_digest does not match its content")
	}
	return b.BOMDigest, nil
}

// Assurance is the set of facts the admission decision rests on. In the signed path every field comes from the verified signed payload.
type Assurance struct {
	Provider        string
	ProviderVersion string
	IssuedAt        time.Time // the completion time of the assessment
	ExpiresAt       time.Time
	Complete        bool
	Passed          bool
	Risk            string
	Capabilities    []string
	EvidenceDigest  string
	SignerKeyID     string
	SubjectName     string // signed subject name (empty when the evidence has none)
	SubjectVersion  string // signed subject version (empty when the evidence has none)
	Signed          bool
	// TreeDigest is the signed subject.tree_digest ("" when the evidence carries none).
	TreeDigest string
	// SemanticallyChecked is true when the evidence carried the pipeline members and they were re-checked (checks vs complete, findings vs counts, signer).
	SemanticallyChecked bool
	// EvaluationCheck / EvaluationResultDigest are the `evaluation` check as the evidence states it.
	EvaluationCheck, EvaluationResultDigest string
	// SBOMDigest is the verified bom_digest of the signed SBOM ("" when the evidence carries none).
	SBOMDigest string
	// ArtifactKind is the kind of the artifact (policy.KindSkill or policy.KindHook) derived from the signed subject.artifact_type.
	ArtifactKind string
	// ReviewOnly is true when the evidence is not CLEAR only because skil's verdict is REVIEW (status PASS or WARN, closure not UNSAFE): the
	// one outcome policy.assurance.review_requires_approval turns into an approval case.
	ReviewOnly bool
}

// RiskFromCounts is the deterministic risk mapping, applied to the SIGNED finding counts (never to a caller-supplied label):
//
//	critical_count > 0 -> "critical"
//	high_count     > 0 -> "high"
//	medium_count   > 0 -> "medium"
//	otherwise          -> "low"   (including low-severity findings and none at all)
func RiskFromCounts(critical, high, medium int) string {
	switch {
	case critical > 0:
		return "critical"
	case high > 0:
		return "high"
	case medium > 0:
		return "medium"
	}
	return "low"
}

// DeriveAssurance verifies the signed security evidence against the trusted keys of the policy and derives the assurance facts from it.
// It returns a deny code and message for every way this can fail; callers add them as DENY reasons. Derivation:
//
//	passed       = scan.status == "PASS" && scan.verdict == "CLEAR" && assurance.closure_state != "UNSAFE"
//	review_only  = !passed && scan.status in (PASS, WARN) && scan.verdict == "REVIEW" && closure_state != "UNSAFE"  (policy decides: DENY, or
//	               REVIEW_REQUIRED/ALLOW with a signed approval when assurance.review_requires_approval)
//	complete     = payload.complete
//	risk         = RiskFromCounts(critical_count, high_count, medium_count)
//	capabilities = payload.capabilities
//	provider, provider_version, issued_at (completed_at), expires_at = payload
//
// The subject digest of the payload must equal the requested subject digest; evidence past expires_at (or without one) is refused.
func DeriveAssurance(v *attestation.Verifier, env attestation.DSSEEnvelope, p policy.Policy, subjectDigest, environment, tenant string, now time.Time) (Assurance, string, error) {
	use := attestation.KeyUse{Purpose: attestation.PurposeEvidenceProvider, Environment: environment, Tenant: tenant}
	res, err := v.VerifyDSSEFor(env, p.Signatures.TrustedKeys, use, SecurityEvidencePayloadType, p.Signatures.Threshold, now)
	if err != nil {
		return Assurance{}, "SKGATE-EVIDENCE-SIGNATURE-INVALID", err
	}
	if err := attestation.RejectDuplicateKeys(res.Payload); err != nil {
		return Assurance{}, "SKGATE-EVIDENCE-PAYLOAD-INVALID", err
	}
	var ev SecurityEvidenceV1
	if err := json.Unmarshal(res.Payload, &ev); err != nil {
		return Assurance{}, "SKGATE-EVIDENCE-PAYLOAD-INVALID", err
	}
	if ev.SchemaVersion != securityEvidenceSchema {
		return Assurance{}, "SKGATE-EVIDENCE-PAYLOAD-INVALID", fmt.Errorf("unsupported security evidence schema_version %q", ev.SchemaVersion)
	}
	// Namespace authority: the signed subject name decides which namespaces a signer may judge. Only keys that permit it count towards the threshold.
	use.SubjectName = ev.Subject.Name
	allowed := 0
	for _, id := range res.KeyIDs {
		if attestation.PermitsSubject(p.Signatures.TrustedKeys, id, use) {
			allowed++
		}
	}
	if allowed < max(p.Signatures.Threshold, 1) {
		return Assurance{}, "SKGATE-EVIDENCE-SIGNER-SCOPE", fmt.Errorf("the signer is not authorised for artifact %q (key scope artifact_namespaces)", ev.Subject.Name)
	}
	if ev.Subject.Digest != subjectDigest {
		return Assurance{}, "SKGATE-EVIDENCE-SUBJECT-MISMATCH", errors.New("signed evidence is about another artifact digest")
	}
	if ev.IssuedAt.IsZero() || ev.IssuedAt.After(now.Add(evidenceClockSkew)) {
		return Assurance{}, "SKGATE-EVIDENCE-PAYLOAD-INVALID", errors.New("signed evidence has no issued_at or it lies in the future")
	}
	if ev.ExpiresAt.IsZero() {
		return Assurance{}, "SKGATE-EVIDENCE-EXPIRY-MISSING", errors.New("signed evidence carries no expires_at")
	}
	if !now.Before(ev.ExpiresAt) {
		return Assurance{}, "SKGATE-EVIDENCE-EXPIRED", fmt.Errorf("signed evidence expired at %s", ev.ExpiresAt.UTC().Format(time.RFC3339))
	}
	kind, kerr := KindFromArtifactType(ev.Subject.ArtifactType)
	if kerr != nil {
		return Assurance{}, "SKGATE-ARTIFACT-KIND-UNKNOWN", kerr
	}
	caps := append([]string{}, ev.Capabilities...)
	if ev.Subject.TreeDigest != "" {
		if err := digest.ValidateSHA256(ev.Subject.TreeDigest); err != nil {
			return Assurance{}, "SKGATE-EVIDENCE-PAYLOAD-INVALID", fmt.Errorf("signed subject.tree_digest: %w", err)
		}
	}
	sbomDigest := ""
	if len(ev.SBOM) > 0 && string(ev.SBOM) != "null" {
		d, serr := VerifySBOM(ev.SBOM, subjectDigest, ev.Subject.TreeDigest)
		if serr != nil {
			return Assurance{}, "SKGATE-EVIDENCE-SBOM-INVALID", serr
		}
		sbomDigest = d
	}
	semantic := false
	evalCheck, evalDigest := "", ""
	if ev.Pipeline != nil || len(ev.Checks) > 0 {
		var code string
		var serr error
		if evalCheck, evalDigest, code, serr = semanticChecks(&ev, res.KeyID); serr != nil {
			return Assurance{}, code, serr
		}
		semantic = true
	}
	passed := ev.Scan.Status == "PASS" && ev.Scan.Verdict == "CLEAR" && ev.Assurance.ClosureState != "UNSAFE"
	reviewOnly := !passed && (ev.Scan.Status == "PASS" || ev.Scan.Status == "WARN") && ev.Scan.Verdict == "REVIEW" && ev.Assurance.ClosureState != "UNSAFE"
	return Assurance{
		Provider:            ev.Provider,
		ProviderVersion:     ev.ProviderVersion,
		IssuedAt:            ev.IssuedAt.UTC(),
		ExpiresAt:           ev.ExpiresAt.UTC(),
		Complete:            ev.Complete,
		Passed:              passed,
		ReviewOnly:          reviewOnly,
		TreeDigest:          ev.Subject.TreeDigest,
		SBOMDigest:          sbomDigest,
		SemanticallyChecked: semantic, EvaluationCheck: evalCheck, EvaluationResultDigest: evalDigest,
		Risk:           RiskFromCounts(ev.Scan.CriticalCount, ev.Scan.HighCount, ev.Scan.MediumCount),
		Capabilities:   caps,
		EvidenceDigest: ev.EvidenceDigest,
		SubjectName:    ev.Subject.Name,
		SubjectVersion: ev.Subject.Version,
		SignerKeyID:    res.KeyID,
		Signed:         true,
		ArtifactKind:   kind,
	}, "", nil
}

// claimMismatches lists the claim fields a caller stated that differ from the derived values. An absent claim is not a mismatch.
func claimMismatches(c Evidence, a Assurance) []string {
	var bad []string
	if c.Provider != "" && c.Provider != a.Provider {
		bad = append(bad, "provider")
	}
	if c.ProviderVersion != "" && c.ProviderVersion != a.ProviderVersion {
		bad = append(bad, "provider_version")
	}
	if c.CompletedAt != nil && !c.CompletedAt.Equal(a.IssuedAt) {
		bad = append(bad, "completed_at")
	}
	if c.Complete != nil && *c.Complete != a.Complete {
		bad = append(bad, "complete")
	}
	if c.Passed != nil && *c.Passed != a.Passed {
		bad = append(bad, "passed")
	}
	if c.Risk != "" && c.Risk != a.Risk {
		bad = append(bad, "risk")
	}
	if c.Capabilities != nil {
		got, want := slices.Clone(c.Capabilities), slices.Clone(a.Capabilities)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			bad = append(bad, "capabilities")
		}
	}
	return bad
}

// unsignedAssurance takes the claims from the request. Reachable only with policy.assurance.allow_unsigned_evidence, which production refuses.
func unsignedAssurance(c Evidence) Assurance {
	a := Assurance{Provider: c.Provider, ProviderVersion: c.ProviderVersion, Risk: c.Risk, Capabilities: c.Capabilities}
	if c.CompletedAt != nil {
		a.IssuedAt = *c.CompletedAt
	}
	a.Complete = c.Complete != nil && *c.Complete
	a.Passed = c.Passed != nil && *c.Passed
	return a
}

// pipelineBaseline is skil's fixed required-check set (skil.required-checks/v1). skgate does not trust the `complete` member: it derives it.
var pipelineBaseline = []string{"static-scan", "dependency-analysis", "vulnerability-lookup", "malware-signatures", "capability-analysis", "assurance-closure", "evaluation", "package-signature", "provenance"}

// semanticChecks re-derives from the signed payload what the signature merely covers: `complete` from the checks (every baseline check exactly once,
// required, executed), the severity counts from the findings, and the signer from the pipeline record. A payload whose members contradict each other is
// refused, whoever signed it. It returns the `evaluation` check outcome and result digest as stated.
func semanticChecks(ev *SecurityEvidenceV1, signerKeyID string) (evalOutcome, evalDigest, code string, err error) {
	const bad = "SKGATE-EVIDENCE-SEMANTICS"
	if ev.Pipeline == nil || ev.Pipeline.Profile != "skil.evidence-pipeline/v1" || ev.Pipeline.PolicyVersion != "skil.required-checks/v1" {
		return "", "", bad, errors.New("evidence carries checks but not a recognised pipeline profile / required-checks policy")
	}
	seen := map[string]int{}
	derived := true
	for _, c := range ev.Checks {
		seen[c.ID]++
		switch c.Outcome {
		case "executed":
		case "skipped", "failed":
			derived = false
		default:
			return "", "", bad, fmt.Errorf("check %q has unknown outcome %q", c.ID, c.Outcome)
		}
		if !c.Required {
			derived = false
		}
		if c.ID == "evaluation" {
			evalOutcome, evalDigest = c.Outcome, c.ResultDigest
		}
	}
	for _, id := range pipelineBaseline {
		if seen[id] != 1 {
			derived = false
		}
	}
	for id, n := range seen {
		if n > 1 || !slices.Contains(pipelineBaseline, id) {
			derived = false // a duplicate or unknown check never makes evidence complete
		}
	}
	if derived != ev.Complete {
		return "", "", bad, fmt.Errorf("complete=%v contradicts the checks (derived %v)", ev.Complete, derived)
	}
	var crit, high, med, low int
	for _, f := range ev.Findings {
		if f.Suppressed {
			continue
		}
		switch strings.ToLower(f.Severity) {
		case "critical":
			crit++
		case "high":
			high++
		case "medium":
			med++
		case "low":
			low++
		}
	}
	if crit != ev.Scan.CriticalCount || high != ev.Scan.HighCount || med != ev.Scan.MediumCount || low != ev.Scan.LowCount {
		return "", "", bad, errors.New("the severity counts contradict the findings")
	}
	if strings.HasPrefix(signerKeyID, "sha256:") && ev.Pipeline.SignerKeyID != "" && ev.Pipeline.SignerKeyID != signerKeyID {
		return "", "", bad, errors.New("pipeline.signer_key_id is not the key that signed the envelope")
	}
	return evalOutcome, evalDigest, "", nil
}
