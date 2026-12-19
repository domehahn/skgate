// Package testutil builds signed skil security evidence and keys for tests. It is imported by tests only.
package testutil

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

const EvidencePayloadType = "application/vnd.skil.security-evidence.v1+json"

// Evidence mirrors skil's SecurityEvidenceV1 JSON (internal/evidence/v1.go) field for field.
type Evidence struct {
	SchemaVersion   string `json:"schema_version"`
	Provider        string `json:"provider"`
	ProviderVersion string `json:"provider_version"`
	Subject         struct {
		Digest       string `json:"digest"`
		ArtifactType string `json:"artifact_type"`
		Name         string `json:"name,omitempty"`
		Version      string `json:"version,omitempty"`
		TreeDigest   string `json:"tree_digest,omitempty"`
	} `json:"subject"`
	Scan struct {
		Status        string `json:"status"`
		Verdict       string `json:"verdict"`
		CriticalCount int    `json:"critical_count"`
		HighCount     int    `json:"high_count"`
		MediumCount   int    `json:"medium_count"`
		LowCount      int    `json:"low_count"`
	} `json:"scan"`
	Verification struct {
		DeclaredVsObservedMatch bool     `json:"declared_vs_observed_match"`
		Mismatches              []string `json:"mismatches"`
	} `json:"verification"`
	Assurance struct {
		ClosureState               string  `json:"closure_state"`
		CompletenessClassification string  `json:"completeness_classification"`
		CompletionRatio            float64 `json:"completion_ratio"`
	} `json:"assurance"`
	Capabilities []string `json:"capabilities"`
	Risk         struct {
		TrustScore float64 `json:"trust_score"`
		TrustLevel string  `json:"trust_level"`
	} `json:"risk"`
	Complete       bool      `json:"complete"`
	Checks         []Check   `json:"checks,omitempty"`
	Findings       []Finding `json:"findings,omitempty"`
	Pipeline       *Pipeline `json:"pipeline,omitempty"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	EvidenceDigest string    `json:"evidence_digest"`
	// SBOM is skil's per-skill bill of materials. Sign adds a valid one bound to the subject (package and tree digest) when the evidence carries
	// a tree digest and none is set, unless OmitSBOM is true.
	SBOM     json.RawMessage `json:"sbom,omitempty"`
	OmitSBOM bool            `json:"-"`
}

// DefaultEvaluationRecordDigest is the record digest of the evaluation check of Clean evidence: the record digest the Verified Evaluations of the
// tests use (ProductionEvaluation and the admission evaluation tests).
var DefaultEvaluationRecordDigest = "sha256:" + strings.Repeat("1", 64)

// SBOMFor builds a valid skil.skill-bom/v1 member (as skil's SkillBOMV1.ComputeDigest computes bom_digest) for a package and tree digest.
func SBOMFor(pkg, tree string) json.RawMessage {
	bom := map[string]any{"format": "skil.skill-bom/v1", "package_digest": pkg, "tree_digest": tree,
		"files":        []any{map[string]any{"path": "SKILL.md", "sha256": strings.Repeat("a", 64)}, map[string]any{"path": "scripts/run.sh", "sha256": strings.Repeat("b", 64), "executable": true}},
		"dependencies": []any{map[string]any{"ecosystem": "PyPI", "package": "requests", "version": "2.31.0"}}, "license": "MIT", "bom_digest": ""}
	canon, err := json.Marshal(bom)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(canon)
	bom["bom_digest"] = "sha256:" + hex.EncodeToString(sum[:])
	out, err := json.Marshal(bom)
	if err != nil {
		panic(err)
	}
	return out
}

// Legacy strips the skil evidence-pipeline members (checks, findings, pipeline) from evidence: what skil emitted before the pipeline existed.
func Legacy(e Evidence) Evidence {
	e.Checks, e.Findings, e.Pipeline = nil, nil, nil
	return e
}

// Check, Finding and Pipeline mirror the skil evidence-pipeline members skgate re-checks.
type Check struct {
	ID           string `json:"id"`
	Required     bool   `json:"required"`
	Outcome      string `json:"outcome"`
	ResultDigest string `json:"result_digest,omitempty"`
}
type Finding struct {
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	Suppressed bool   `json:"suppressed,omitempty"`
}
type Pipeline struct {
	Profile       string `json:"profile"`
	PolicyVersion string `json:"policy_version"`
	SignerKeyID   string `json:"signer_key_id,omitempty"`
}

// WithPipeline adds the pipeline members of a complete skil evidence: every baseline check executed (the evaluation check with the given record digest).
func WithPipeline(e Evidence, evalRecordDigest string) Evidence {
	e.Checks = nil
	for _, id := range []string{"static-scan", "dependency-analysis", "vulnerability-lookup", "malware-signatures", "capability-analysis", "assurance-closure", "evaluation", "package-signature", "provenance"} {
		c := Check{ID: id, Required: true, Outcome: "executed"}
		if id == "evaluation" {
			c.ResultDigest = evalRecordDigest
		}
		e.Checks = append(e.Checks, c)
	}
	e.Pipeline = &Pipeline{Profile: "skil.evidence-pipeline/v1", PolicyVersion: "skil.required-checks/v1"}
	e.Complete = true
	return e
}

// Clean returns passing, complete evidence for digest, issued at now and valid for 24h.
func Clean(digest string, now time.Time) Evidence {
	var e Evidence
	e.SchemaVersion, e.Provider, e.ProviderVersion = "1.0", "skil", "0.6.0"
	e.Subject.Digest, e.Subject.ArtifactType = digest, "compiled-skill"
	e.Scan.Status, e.Scan.Verdict = "PASS", "CLEAR"
	e.Assurance.ClosureState, e.Assurance.CompletenessClassification, e.Assurance.CompletionRatio = "SAFE", "FULL", 1
	e.Capabilities = []string{"filesystem_read"}
	e.Risk.TrustLevel = "UNVERIFIED"
	e.Complete = true
	e.IssuedAt, e.ExpiresAt = now.UTC().Truncate(time.Second), now.UTC().Truncate(time.Second).Add(24*time.Hour)
	e.EvidenceDigest = "sha256:" + strings.Repeat("e", 64)
	// complete evidence of the skil evidence pipeline: skgate re-derives `complete` from these members (require_complete counts nothing else)
	return WithPipeline(e, DefaultEvaluationRecordDigest)
}

// Sign signs the evidence as skil does: Ed25519 over the DSSE PAE of the exact payload bytes.
func Sign(ev Evidence, priv ed25519.PrivateKey, keyID string) *attestation.DSSEEnvelope {
	if ev.Pipeline != nil && ev.Findings == nil {
		// pipeline evidence lists one finding per counted severity (skgate re-derives the counts from the findings)
		for _, sc := range []struct {
			sev string
			n   int
		}{{"critical", ev.Scan.CriticalCount}, {"high", ev.Scan.HighCount}, {"medium", ev.Scan.MediumCount}, {"low", ev.Scan.LowCount}} {
			for i := 0; i < sc.n; i++ {
				ev.Findings = append(ev.Findings, Finding{RuleID: "TEST-" + sc.sev, Severity: sc.sev})
			}
		}
	}
	if ev.SBOM == nil && !ev.OmitSBOM && ev.Subject.TreeDigest != "" {
		ev.SBOM = SBOMFor(ev.Subject.Digest, ev.Subject.TreeDigest)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		panic(err)
	}
	return SignRaw(EvidencePayloadType, raw, priv, keyID)
}

// SignRaw signs arbitrary payload bytes under a payload type.
func SignRaw(payloadType string, raw []byte, priv ed25519.PrivateKey, keyID string) *attestation.DSSEEnvelope {
	sig := ed25519.Sign(priv, attestation.PAE(payloadType, raw))
	return &attestation.DSSEEnvelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(raw), Signatures: []attestation.DSSESignature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}}}
}

// Key returns a fresh Ed25519 key pair and the policy entry that trusts it.
func Key(t testing.TB, id string) (ed25519.PrivateKey, attestation.TrustedKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return priv, attestation.TrustedKey{ID: id, Purpose: attestation.PurposeEvidenceProvider, Algorithm: attestation.AlgEd25519, PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

// KeyFor is Key with an explicit purpose.
func KeyFor(t testing.TB, id, purpose string) (ed25519.PrivateKey, attestation.TrustedKey) {
	t.Helper()
	priv, k := Key(t, id)
	k.Purpose = purpose
	return priv, k
}
