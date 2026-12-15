package admission

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

// testdata/skil-pipeline-evidence.json was produced by the REAL skil evidence CLI (skil PR #131, commit ca3655c:
// `skil evidence emit skill.tgz --runner-id ci-1 --signing-key evidence.pem ...` over tests/fixtures/clean-skill packaged with `skil package build`).
// This pins what skgate does with it: the signature verifies for an evidence-provider key, the subject is the PACKAGE digest, and the facts are
// derived honestly: no executed OSV/YARA/evaluation checks means complete=false, and verdict REVIEW (one low finding) is not "passed".
func TestRealSkilPipelineEvidence(t *testing.T) {
	raw, err := os.ReadFile("testdata/skil-pipeline-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile("testdata/skil-pipeline-evidence-key.pem")
	key := attestation.TrustedKey{ID: env.Signatures[0].KeyID, Purpose: attestation.PurposeEvidenceProvider, Algorithm: attestation.AlgEd25519, PublicKeyPEM: string(pem)}
	p := basePolicy()
	p.Assurance.AllowUnsignedEvidence = false
	p.Assurance.MinimumVersion = "0.1.0"
	p.Assurance.RequireComplete = false
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	const pkg = "sha256:266c5fc96389d79f5c62fac404fa6043c0c152cbff1f7561297470873dadbdad"
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	a, code, err := DeriveAssurance(New(p).Verifier, env, p, pkg, "production", "", now)
	if err != nil {
		t.Fatalf("%s: %v", code, err)
	}
	if a.Provider != "skil" || a.Complete || a.Passed || a.Risk != "low" || a.SubjectName != "safe-reviewer" {
		t.Fatalf("derived facts: %+v", a)
	}
	// the same envelope under a builder-purpose key is refused: the purpose model applies to real evidence too
	key.Purpose = attestation.PurposeBuilder
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	if _, code, err := DeriveAssurance(New(p).Verifier, env, p, pkg, "production", "", now); err == nil || code != "SKGATE-EVIDENCE-SIGNATURE-INVALID" {
		t.Fatalf("a builder key was accepted for evidence: %s %v", code, err)
	}
}
