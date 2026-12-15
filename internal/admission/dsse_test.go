package admission

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

// The real provenance produced by the pinned skil for the artifact below, signed Ed25519 over the DSSE PAE.
const skilDigest = "sha256:b7b92570ee63c1fea10242e21163dab65030b2e9081a53fb63106cc29db3e31a"

func skilEvidence(t *testing.T) (*attestation.DSSEEnvelope, attestation.TrustedKey) {
	t.Helper()
	raw, err := os.ReadFile("../crypto/attestation/testdata/skil-provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile("../crypto/attestation/testdata/skil-provenance-key.pem")
	return &env, attestation.TrustedKey{ID: env.Signatures[0].KeyID, Purpose: attestation.PurposeBuilder, Algorithm: attestation.AlgEd25519, PublicKeyPEM: string(pem)}
}

func TestProductionPolicyAdmitsARealSkilArtifact(t *testing.T) {
	now := time.Now()
	env, key := skilEvidence(t)
	p := basePolicy()
	p.Signatures.Required, p.Provenance.Required = true, true
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	req := baseReq(now)
	req.Subject.Digest, req.Evidence.SubjectDigest, req.Evidence.DSSEEnvelope = skilDigest, skilDigest, env
	if d := New(p).Evaluate(req); d.Decision != Allow {
		t.Fatalf("got %s %v", d.Decision, d.Reasons)
	}
	for name, mutate := range map[string]func(){
		"another artifact digest": func() { req.Subject.Digest = "sha256:" + strings.Repeat("0", 64) },
		"no trusted keys":         func() { p.Signatures.TrustedKeys = nil },
		"another trusted key": func() {
			p.Signatures.TrustedKeys = []attestation.TrustedKey{{ID: key.ID, Purpose: key.Purpose, Algorithm: attestation.AlgEd25519, PublicKeyPEM: strings.Replace(key.PublicKeyPEM, "A", "B", 1)}}
		},
		"tampered signature": func() {
			c := *env
			c.Signatures = []attestation.DSSESignature{{KeyID: key.ID, Sig: "AAAA" + env.Signatures[0].Sig[4:]}}
			req.Evidence.DSSEEnvelope = &c
		},
	} {
		reqSave, keysSave := req, p.Signatures.TrustedKeys
		mutate()
		if d := New(p).Evaluate(req); d.Decision == Allow {
			t.Errorf("%s: admitted", name)
		}
		req, p.Signatures.TrustedKeys = reqSave, keysSave
	}
}

func TestProvenanceWithoutVerificationIsNotEvidence(t *testing.T) {
	env, _ := skilEvidence(t)
	p := basePolicy()
	p.Provenance.Required = true // no trusted keys at all: the payloadType alone must not pass
	req := baseReq(time.Now())
	req.Subject.Digest, req.Evidence.DSSEEnvelope = skilDigest, env
	if d := New(p).Evaluate(req); d.Decision == Allow {
		t.Fatal("unverified DSSE provenance admitted")
	}
}

func TestSignatureForAnotherArtifactIsRejectedEvenWithoutProvenanceRequirement(t *testing.T) {
	env, key := skilEvidence(t)
	p := basePolicy()
	p.Signatures.Required = true
	p.Signatures.TrustedKeys = []attestation.TrustedKey{key}
	req := baseReq(time.Now())
	req.Evidence.DSSEEnvelope = env // validly signed, but about skilDigest, not about the subject below
	d := New(p).Evaluate(req)
	if d.Decision == Allow || d.Reasons[0].Code != "SKGATE-DSSE-INVALID" {
		t.Fatalf("got %s %v", d.Decision, d.Reasons)
	}
	req.Subject.Digest, req.Evidence.SubjectDigest = skilDigest, skilDigest
	if d := New(p).Evaluate(req); d.Decision != Allow {
		t.Fatalf("got %s %v", d.Decision, d.Reasons)
	}
}
