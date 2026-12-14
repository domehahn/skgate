package attestation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"github.com/domehahn/skgate/internal/trust"
	"math/big"
	"strings"
	"testing"
	"time"
)

func sigstoreBundle(t *testing.T, priv *ecdsa.PrivateKey, digestHex string) SigstoreBundle {
	t.Helper()
	pubBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	raw, _ := hex.DecodeString(digestHex)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	b := SigstoreBundle{MediaType: "application/vnd.dev.sigstore.bundle+json"}
	b.MessageSignature.Signature = base64.StdEncoding.EncodeToString(sig)
	b.VerificationMaterial.PublicKeyPem = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
	return b
}

func TestSigstoreKeyBundleIsAcceptedOnlyForAPinnedKey(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hexd := strings.Repeat("a", 64)
	b := sigstoreBundle(t, priv, hexd)
	if err := NewVerifier().VerifySigstore(b, "sha256:"+hexd, nil); err == nil {
		t.Fatal("a key that arrives inside the evidence was accepted")
	}
	tr := trust.NewTrustRoots()
	tr.TrustedPublicKeys["ci"] = &priv.PublicKey
	if err := NewVerifierWithRoots(tr).VerifySigstore(b, "sha256:"+hexd, nil); err != nil {
		t.Fatalf("pinned key rejected: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := NewVerifierWithRoots(tr).VerifySigstore(sigstoreBundle(t, other, hexd), "sha256:"+hexd, nil); err == nil {
		t.Fatal("an unpinned key was accepted next to a pinned one")
	}
	if err := NewVerifierWithRoots(tr).VerifySigstore(b, "sha256:"+strings.Repeat("b", 64), nil); err == nil {
		t.Fatal("signature for another digest accepted")
	}
	b.MessageSignature.Signature = hex.EncodeToString([]byte("raw")) // no hex/raw fallback
	if err := NewVerifierWithRoots(tr).VerifySigstore(b, "sha256:"+hexd, nil); err == nil {
		t.Fatal("non-base64 signature accepted")
	}
	if err := NewVerifierWithRoots(tr).VerifySigstore(sigstoreBundle(t, priv, hexd), "sha256:zz", nil); err == nil {
		t.Fatal("malformed artifact digest accepted")
	}
}

func TestSigstoreCertificateNeedsRootsAndPinnedIdentities(t *testing.T) {
	ca, caKey := newCA(t)
	leaf, leafKey := newLeaf(t, ca, caKey, "ci@example.org", time.Now().Add(time.Hour))
	hexd := strings.Repeat("a", 64)
	b := sigstoreBundle(t, leafKey, hexd)
	b.VerificationMaterial.PublicKeyPem = ""
	b.VerificationMaterial.X509CertPem = leaf
	roots := trust.NewTrustRoots()
	roots.FulcioRoots.AddCert(ca)
	if err := NewVerifierWithRoots(roots).VerifySigstore(b, "sha256:"+hexd, []string{"ci@example.org"}); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	for name, v := range map[string]*Verifier{"no roots at all": {TrustRoots: nil}, "empty roots": NewVerifier()} {
		if err := v.VerifySigstore(b, "sha256:"+hexd, []string{"ci@example.org"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := NewVerifierWithRoots(roots).VerifySigstore(b, "sha256:"+hexd, nil); err == nil {
		t.Fatal("a certificate bundle without pinned identities was accepted")
	}
	if err := NewVerifierWithRoots(roots).VerifySigstore(b, "sha256:"+hexd, []string{"someone-else@example.org"}); err == nil {
		t.Fatal("another identity accepted")
	}
}

func TestGitHubAttestationNeedsCertificateChainBuilderAndDigest(t *testing.T) {
	ca, caKey := newCA(t)
	leaf, _ := newLeaf(t, ca, caKey, "gh", time.Now().Add(time.Hour))
	digest := "sha256:" + strings.Repeat("a", 64)
	mk := func() GitHubAttestation {
		a := GitHubAttestation{PredicateType: "https://slsa.dev/provenance/v1", SubjectDigest: digest, Repository: "github.com/domehahn/skgate", Certificate: leaf}
		a.Builder.ID = "https://github.com/actions/runner"
		return a
	}
	roots := trust.NewTrustRoots()
	roots.GitHubAttestationRoots.AddCert(ca)
	v := NewVerifierWithRoots(roots)
	builders := []string{"https://github.com/actions/runner"}
	if err := v.VerifyGitHubAttestation(mk(), digest, builders); err != nil {
		t.Fatalf("valid attestation rejected: %v", err)
	}
	noCert := mk()
	noCert.Certificate = ""
	other := mk()
	other.SubjectDigest = "sha256:" + strings.Repeat("b", 64)
	foreignCA, foreignKey := newCA(t)
	foreignLeaf, _ := newLeaf(t, foreignCA, foreignKey, "gh", time.Now().Add(time.Hour))
	foreign := mk()
	foreign.Certificate = foreignLeaf
	expired, _ := newLeaf(t, ca, caKey, "gh", time.Now().Add(-time.Hour))
	exp := mk()
	exp.Certificate = expired
	for name, c := range map[string]struct {
		att      GitHubAttestation
		builders []string
		v        *Verifier
	}{
		"no certificate": {noCert, builders, v}, "another digest": {other, builders, v}, "builder not pinned": {mk(), []string{"https://other"}, v},
		"no pinned builders": {mk(), nil, v}, "certificate from another CA": {foreign, builders, v}, "expired certificate": {exp, builders, v}, "no roots": {mk(), builders, NewVerifier()},
	} {
		if err := c.v.VerifyGitHubAttestation(c.att, digest, c.builders); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSigstoreGlobMatching(t *testing.T) {
	if !matchIdentity("https://github.com/domehahn/skgate/.github/workflows/release.yml@refs/heads/main", "https://github.com/domehahn/*") {
		t.Fatal("expected glob match for domehahn repository")
	}
	if matchIdentity("https://github.com/malicious/repo", "https://github.com/domehahn/*") {
		t.Fatal("expected glob match failure for malicious repository")
	}
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func newLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, san string, notAfter time.Time) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: san}, EmailAddresses: []string{san}, NotBefore: notAfter.Add(-2 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), k
}
