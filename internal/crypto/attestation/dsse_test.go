package attestation

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const inToto = "application/vnd.in-toto+json"

func pemOf(t *testing.T, pub any) string {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b}))
}

func statement(digestHex string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"` + digestHex + `"}}]}`)
}

func edEnvelope(t *testing.T, priv ed25519.PrivateKey, kid string, payload []byte) DSSEEnvelope {
	return DSSEEnvelope{PayloadType: inToto, Payload: base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{{KeyID: kid, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, PAE(inToto, payload)))}}}
}

// The worked example of the DSSE protocol document: PAE("http://example.com/HelloWorld", "hello world").
func TestPAEMatchesTheProtocolExample(t *testing.T) {
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	if got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatalf("PAE = %q", got)
	}
	// lengths are BYTE lengths, not characters
	if got := string(PAE("t", []byte("é"))); got != "DSSEv1 1 t 2 é" {
		t.Fatalf("PAE multibyte = %q", got)
	}
}

// Independent vector produced by go-securesystemslib (the reference DSSE implementation), not by this code base.
func TestEnvelopeFromTheReferenceImplementationVerifies(t *testing.T) {
	var v struct {
		Ed struct {
			Envelope DSSEEnvelope `json:"envelope"`
			PEM      string       `json:"pem"`
		} `json:"ed25519"`
	}
	raw, err := os.ReadFile("testdata/securesystemslib-ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	keys := []TrustedKey{{ID: "ref", Algorithm: AlgEd25519, PublicKeyPEM: v.Ed.PEM}}
	res, err := NewVerifier().VerifyDSSE(v.Ed.Envelope, keys, inToto, 1, time.Now()) // keyid in that envelope is empty
	if err != nil {
		t.Fatalf("reference envelope rejected: %v", err)
	}
	if err := StatementSubjectDigest(res.Payload, fmt.Sprintf("sha256:%064x", 7)); err != nil {
		t.Fatal(err)
	}
}

// Real artifact produced by the pinned skil (Ed25519 over the PAE): the interoperability the gate used to lack.
func TestRealSkilProvenanceVerifies(t *testing.T) {
	var env DSSEEnvelope
	raw, err := os.ReadFile("testdata/skil-provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pk, _ := os.ReadFile("testdata/skil-provenance-key.pem")
	keys := []TrustedKey{{ID: env.Signatures[0].KeyID, Algorithm: AlgEd25519, PublicKeyPEM: string(pk)}}
	res, err := NewVerifier().VerifyDSSE(env, keys, inToto, 1, time.Now())
	if err != nil {
		t.Fatalf("skil provenance rejected: %v", err)
	}
	if err := StatementSubjectDigest(res.Payload, "sha256:b7b92570ee63c1fea10242e21163dab65030b2e9081a53fb63106cc29db3e31a"); err != nil {
		t.Fatal(err)
	}
	if StatementSubjectDigest(res.Payload, "sha256:"+strings.Repeat("0", 64)) == nil {
		t.Fatal("a statement about another digest must not bind")
	}
}

func TestNegativeCases(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	good := TrustedKey{ID: "k1", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub)}
	payload := statement(strings.Repeat("a", 64))
	v := NewVerifier()
	if _, err := v.VerifyDSSE(edEnvelope(t, priv, "k1", payload), []TrustedKey{good}, inToto, 1, time.Now()); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	mut := func(f func(*DSSEEnvelope)) DSSEEnvelope { e := edEnvelope(t, priv, "k1", payload); f(&e); return e }
	cases := map[string]struct {
		env  DSSEEnvelope
		keys []TrustedKey
		typ  string
	}{
		"wrong key": {edEnvelope(t, otherPriv, "k1", payload), []TrustedKey{good}, inToto},
		"signature of the sha256 of the PAE (the old gate behaviour)": {mut(func(e *DSSEEnvelope) {
			h := sha256.Sum256(PAE(inToto, payload))
			e.Signatures[0].Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, h[:]))
		}), []TrustedKey{good}, inToto},
		"tampered payload": {mut(func(e *DSSEEnvelope) {
			e.Payload = base64.StdEncoding.EncodeToString(statement(strings.Repeat("b", 64)))
		}), []TrustedKey{good}, inToto},
		"wrong payload type":                {mut(func(e *DSSEEnvelope) { e.PayloadType = "text/plain" }), []TrustedKey{good}, inToto},
		"expected type differs":             {edEnvelope(t, priv, "k1", payload), []TrustedKey{good}, "text/plain"},
		"signed under another payload type": {mut(func(e *DSSEEnvelope) { e.PayloadType = "application/other" }), []TrustedKey{good}, "application/other"},
		"keyid names another trusted key":   {edEnvelope(t, priv, "k2", payload), []TrustedKey{good, {ID: "k2", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, otherPub)}}, inToto},
		"no signatures":                     {mut(func(e *DSSEEnvelope) { e.Signatures = nil }), []TrustedKey{good}, inToto},
		"no trusted keys":                   {edEnvelope(t, priv, "k1", payload), nil, inToto},
		"payload not base64":                {mut(func(e *DSSEEnvelope) { e.Payload = string(payload) }), []TrustedKey{good}, inToto},
		"hex signature": {mut(func(e *DSSEEnvelope) {
			e.Signatures[0].Sig = fmt.Sprintf("%x", ed25519.Sign(priv, PAE(inToto, payload)))
		}), []TrustedKey{good}, inToto},
		"raw signature text": {mut(func(e *DSSEEnvelope) { e.Signatures[0].Sig = string(ed25519.Sign(priv, PAE(inToto, payload))) }), []TrustedKey{good}, inToto},
		"declared ecdsa but PEM is ed25519 (algorithm confusion)": {edEnvelope(t, priv, "k1", payload), []TrustedKey{{ID: "k1", Algorithm: AlgECDSAP256, PublicKeyPEM: pemOf(t, pub)}}, inToto},
		"unknown algorithm":                        {edEnvelope(t, priv, "k1", payload), []TrustedKey{{ID: "k1", Algorithm: "rsa", PublicKeyPEM: pemOf(t, pub)}}, inToto},
		"payload with a newline inside the base64": {mut(func(e *DSSEEnvelope) { e.Payload = e.Payload[:8] + "\n" + e.Payload[8:] }), []TrustedKey{good}, inToto},
		"non-canonical trailing bits": {mut(func(e *DSSEEnvelope) { // same 64 signature bytes, but the unused low bits of the last character are set
			const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			sg := e.Signatures[0].Sig
			i := strings.IndexByte(alpha, sg[len(sg)-3])
			e.Signatures[0].Sig = sg[:len(sg)-3] + string(alpha[i|1]) + sg[len(sg)-2:]
		}), []TrustedKey{good}, inToto},
		"payload over the size limit": {mut(func(e *DSSEEnvelope) { e.Payload = strings.Repeat("QUFB", maxDSSEPayload/4+1) }), []TrustedKey{good}, inToto},
		"key not yet valid":           {edEnvelope(t, priv, "k1", payload), []TrustedKey{{ID: "k1", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub), NotBefore: time.Now().Add(time.Hour).Format(time.RFC3339)}}, inToto},
		"key expired (rotated out)":   {edEnvelope(t, priv, "k1", payload), []TrustedKey{{ID: "k1", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub), NotAfter: time.Now().Add(-time.Hour).Format(time.RFC3339)}}, inToto},
		"invalid validity bound":      {edEnvelope(t, priv, "k1", payload), []TrustedKey{{ID: "k1", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub), NotAfter: "tomorrow"}}, inToto},
		"too many signatures": {mut(func(e *DSSEEnvelope) {
			for i := 0; i < 20; i++ {
				e.Signatures = append(e.Signatures, e.Signatures[0])
			}
		}), []TrustedKey{good}, inToto},
	}
	for name, c := range cases {
		if _, err := v.VerifyDSSE(c.env, c.keys, c.typ, 1, time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestECDSAP256SignsTheHashOfThePAE(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := statement(strings.Repeat("c", 64))
	h := sha256.Sum256(PAE(inToto, payload))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	env := DSSEEnvelope{PayloadType: inToto, Payload: base64.URLEncoding.EncodeToString(payload), Signatures: []DSSESignature{{Sig: base64.StdEncoding.EncodeToString(sig)}}}
	key := TrustedKey{ID: "e", Algorithm: AlgECDSAP256, PublicKeyPEM: pemOf(t, &k.PublicKey)}
	if _, err := NewVerifier().VerifyDSSE(env, []TrustedKey{key}, inToto, 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := NewVerifier().VerifyDSSE(env, []TrustedKey{{ID: "e", Algorithm: AlgECDSAP256, PublicKeyPEM: pemOf(t, &p384.PublicKey)}}, inToto, 1, time.Now()); err == nil {
		t.Fatal("a P-384 key must not be accepted as P-256")
	}
}

func TestStatementBinding(t *testing.T) {
	d := strings.Repeat("d", 64)
	if err := StatementSubjectDigest(statement(d), "sha256:"+d); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"not json": "x", "not in-toto": `{"_type":"other","subject":[{"digest":{"sha256":"` + d + `"}}]}`, "no subject": `{"_type":"https://in-toto.io/Statement/v1","subject":[]}`} {
		if StatementSubjectDigest([]byte(p), "sha256:"+d) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if StatementSubjectDigest(statement(d), "sha256:short") == nil {
		t.Error("a malformed artifact digest was accepted")
	}
}

func TestThresholdCountsDistinctKeyMaterialOnly(t *testing.T) {
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	k1 := TrustedKey{ID: "a", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub1)}
	k1again := TrustedKey{ID: "a-copy", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub1)} // same key under a second id
	k2 := TrustedKey{ID: "b", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, pub2)}
	payload := statement(strings.Repeat("e", 64))
	e := edEnvelope(t, priv1, "", payload)
	e.Signatures = append(e.Signatures, e.Signatures[0], e.Signatures[0]) // the same signature repeated
	if _, err := NewVerifier().VerifyDSSE(e, []TrustedKey{k1, k1again, k2}, inToto, 2, time.Now()); err == nil {
		t.Fatal("one key counted several times")
	}
	e.Signatures = append(e.Signatures, edEnvelope(t, priv2, "", payload).Signatures[0])
	if _, err := NewVerifier().VerifyDSSE(e, []TrustedKey{k1, k1again, k2}, inToto, 2, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewVerifier().VerifyDSSE(e, []TrustedKey{k1, k2}, inToto, 3, time.Now()); err == nil {
		t.Fatal("threshold 3 satisfied by 2 keys")
	}
}

func TestRotationOverlapAcceptsEitherWindowKey(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	keys := []TrustedKey{
		{ID: "old", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, oldPub), NotAfter: now.Add(time.Hour).Format(time.RFC3339)},
		{ID: "new", Algorithm: AlgEd25519, PublicKeyPEM: pemOf(t, newPub), NotBefore: now.Add(-time.Hour).Format(time.RFC3339)},
	}
	p := statement(strings.Repeat("f", 64))
	for _, priv := range []ed25519.PrivateKey{oldPriv, newPriv} {
		if _, err := NewVerifier().VerifyDSSE(edEnvelope(t, priv, "", p), keys, inToto, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewVerifier().VerifyDSSE(edEnvelope(t, oldPriv, "", p), keys, inToto, 1, now.Add(2*time.Hour)); err == nil {
		t.Fatal("the rotated-out key still verifies")
	}
}

func TestAmbiguousStatementsAreRejected(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	dup := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + b + `"}}],"subject":[{"digest":{"sha256":"` + a + `"}}]}`
	if StatementSubjectDigest([]byte(dup), "sha256:"+a) == nil {
		t.Fatal("duplicate subject member accepted")
	}
	dupDigest := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + b + `","sha256":"` + a + `"}}]}`
	if StatementSubjectDigest([]byte(dupDigest), "sha256:"+a) == nil {
		t.Fatal("duplicate digest member accepted")
	}
}
