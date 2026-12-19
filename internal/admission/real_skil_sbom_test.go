package admission

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

// testdata/skil-sbom-evidence.json was produced by the REAL skil evidence CLI at skil main 366de44 (WP10: signed skill declaration and per-skill SBOM):
// `skil package build tests/fixtures/clean-skill`, `skil package sign`, `skil provenance create`, then `skil evidence emit skill.tgz --osv --osv-offline
// --yara-builtin --trusted-keys authors.json --package-signature ... --provenance ... --signing-key ev.pem` with throw-away TEST keys (only the public
// evidence key is kept, testdata/skil-sbom-evidence-key.pem). It pins that skgate's SBOM verification agrees with skil's bom_digest computation
// (SkillBOMV1.ComputeDigest) on real output, and that the binding to package and tree digest holds.
func TestRealSkilSBOMVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/skil-sbom-evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile("testdata/skil-sbom-evidence-key.pem")
	key := attestation.TrustedKey{ID: env.Signatures[0].KeyID, Purpose: attestation.PurposeEvidenceProvider, Algorithm: attestation.AlgEd25519, PublicKeyPEM: string(pem)}
	p := basePolicy()
	p.Assurance.AllowUnsignedEvidence = false
	p.Assurance.MinimumVersion = "0.1.0"
	p.Assurance.RequireComplete = false
	p.Assurance.RequireSBOM = true
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	const pkg = "sha256:958ce2388b2a7cce99aadfd83ca8e1b8db78177e14f044e5a7982013a1cf90b3"
	const tree = "sha256:6d1d2bc98c5e02db332cfaa64f47f42d0da96bb01dda874f821a52ce91dc3335"
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	a, code, err := DeriveAssurance(New(p).Verifier, env, p, pkg, "production", "", now)
	if err != nil {
		t.Fatalf("%s: %v", code, err)
	}
	if a.TreeDigest != tree || !strings.HasPrefix(a.SBOMDigest, "sha256:") || !a.SemanticallyChecked {
		t.Fatalf("derived: tree %s sbom %q semantic %v", a.TreeDigest, a.SBOMDigest, a.SemanticallyChecked)
	}
	// the real SBOM directly: bound to this package and tree, and to nothing else
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	var ev SecurityEvidenceV1
	if err := json.Unmarshal(payload, &ev); err != nil {
		t.Fatal(err)
	}
	if d, err := VerifySBOM(ev.SBOM, pkg, tree); err != nil || d != a.SBOMDigest {
		t.Fatalf("VerifySBOM: %s %v", d, err)
	}
	if _, err := VerifySBOM(ev.SBOM, pkg, "sha256:"+strings.Repeat("0", 64)); err == nil {
		t.Fatal("the real SBOM verified for another tree")
	}
	if _, err := VerifySBOM(ev.SBOM, "sha256:"+strings.Repeat("0", 64), tree); err == nil {
		t.Fatal("the real SBOM verified for another package")
	}
	tampered := json.RawMessage(strings.Replace(string(ev.SBOM), `"path":"SKILL.md"`, `"path":"SKILL.MD"`, 1))
	if _, err := VerifySBOM(tampered, pkg, tree); err == nil {
		t.Fatal("an edited real SBOM verified")
	}
}
