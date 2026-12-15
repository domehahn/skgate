package admission

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	Capabilities   []string  `json:"capabilities"`
	Complete       bool      `json:"complete"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	EvidenceDigest string    `json:"evidence_digest"`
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
	Signed          bool
	// TreeDigest is the signed subject.tree_digest ("" when the evidence carries none).
	TreeDigest string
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
	caps := append([]string{}, ev.Capabilities...)
	if ev.Subject.TreeDigest != "" {
		if err := digest.ValidateSHA256(ev.Subject.TreeDigest); err != nil {
			return Assurance{}, "SKGATE-EVIDENCE-PAYLOAD-INVALID", fmt.Errorf("signed subject.tree_digest: %w", err)
		}
	}
	passed := ev.Scan.Status == "PASS" && ev.Scan.Verdict == "CLEAR" && ev.Assurance.ClosureState != "UNSAFE"
	reviewOnly := !passed && (ev.Scan.Status == "PASS" || ev.Scan.Status == "WARN") && ev.Scan.Verdict == "REVIEW" && ev.Assurance.ClosureState != "UNSAFE"
	return Assurance{
		Provider:        ev.Provider,
		ProviderVersion: ev.ProviderVersion,
		IssuedAt:        ev.IssuedAt.UTC(),
		ExpiresAt:       ev.ExpiresAt.UTC(),
		Complete:        ev.Complete,
		Passed:          passed,
		ReviewOnly:      reviewOnly,
		TreeDigest:      ev.Subject.TreeDigest,
		Risk:            RiskFromCounts(ev.Scan.CriticalCount, ev.Scan.HighCount, ev.Scan.MediumCount),
		Capabilities:    caps,
		EvidenceDigest:  ev.EvidenceDigest,
		SubjectName:     ev.Subject.Name,
		SignerKeyID:     res.KeyID,
		Signed:          true,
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
