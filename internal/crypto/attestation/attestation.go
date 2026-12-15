package attestation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/trust"
)

type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type DSSEEnvelope struct {
	Payload     string          `json:"payload"`
	PayloadType string          `json:"payloadType"`
	Signatures  []DSSESignature `json:"signatures"`
}

type SigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		PublicKeyPem string `json:"publicKeyPem,omitempty"`
		X509CertPem  string `json:"x509CertPem,omitempty"`
	} `json:"verificationMaterial"`
	MessageSignature struct {
		Signature string `json:"signature"`
	} `json:"messageSignature"`
}

type GitHubAttestation struct {
	PredicateType string `json:"predicateType"`
	Builder       struct {
		ID string `json:"id"`
	} `json:"builder"`
	SubjectDigest string `json:"subjectDigest"`
	Repository    string `json:"repository"`
	Workflow      string `json:"workflow"`
	Certificate   string `json:"certificate,omitempty"`
}

type Verifier struct {
	TrustRoots *trust.TrustRoots
}

func NewVerifier() *Verifier {
	return &Verifier{
		TrustRoots: trust.NewTrustRoots(),
	}
}

func NewVerifierWithRoots(tr *trust.TrustRoots) *Verifier {
	return &Verifier{
		TrustRoots: tr,
	}
}

func (v *Verifier) WithTrustRoots(tr *trust.TrustRoots) *Verifier {
	if tr != nil {
		v.TrustRoots = tr
	}
	return v
}

// Algorithms a trusted DSSE key may declare. The algorithm is taken from the trusted key in the policy, never from the envelope,
// and it must match the type of the PEM key (no algorithm confusion, no fallback between schemes).
const (
	AlgEd25519   = "ed25519"           // Ed25519 over the PAE bytes themselves (RFC 8032: the algorithm hashes internally; no pre-hash)
	AlgECDSAP256 = "ecdsa-p256-sha256" // ECDSA P-256, signature ASN.1 DER, over SHA-256(PAE)
)

// TrustedKey is one reviewed DSSE verification key of the policy.
type TrustedKey struct {
	ID           string `json:"id"`
	Algorithm    string `json:"algorithm"`
	PublicKeyPEM string `json:"public_key_pem"`
	// Key rotation: a key is only used inside [NotBefore, NotAfter] (RFC 3339, empty = unbounded). Both ends are checked against the verifier clock.
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	// Purpose says what this key may vouch for. A valid signature proves who signed, not that the signer may judge the content: evidence is only
	// accepted from "evidence-provider" keys, in-toto provenance/signature statements from "builder" keys, approvals from "approver" keys, verified evaluations from "evaluation-verifier" keys. A key
	// has exactly one purpose and the same key material may not appear under two purposes (policy validation).
	Purpose string `json:"purpose"`
	// Scope optionally narrows where the key is authoritative (empty = everywhere, which a reviewer must consciously accept).
	Scope *KeyScope `json:"scope,omitempty"`
}

// Key purposes.
const (
	PurposeEvidenceProvider = "evidence-provider"
	PurposeBuilder          = "builder"
	PurposeApprover         = "approver"
	// PurposeEvaluationVerifier is the key of skeval's independent verifier: the only key that may sign a Verified Evaluation
	// (application/vnd.skeval.verified-evaluation.v1+json). It is never an evidence, decision or approval key.
	PurposeEvaluationVerifier = "evaluation-verifier"
)

// ValidPurpose reports whether p is a known key purpose.
func ValidPurpose(p string) bool {
	return p == PurposeEvidenceProvider || p == PurposeBuilder || p == PurposeApprover || p == PurposeEvaluationVerifier
}

// KeyScope restricts a key to environments, tenants and artifact namespaces (a subject name equal to a namespace or below "<namespace>/").
type KeyScope struct {
	Environments       []string `json:"environments,omitempty"`
	Tenants            []string `json:"tenants,omitempty"`
	ArtifactNamespaces []string `json:"artifact_namespaces,omitempty"`
}

// KeyUse is what a key is being used for right now.
type KeyUse struct {
	Purpose     string
	Environment string
	Tenant      string
	// SubjectName is only known after the payload is parsed; leave it empty for the pre-verification filter (namespaces are then not checked).
	SubjectName string
}

func inList(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// permits reports whether the key may be used for u. checkNamespace=false skips the namespace test (done after the payload is parsed).
func (k TrustedKey) permits(u KeyUse, checkNamespace bool) bool {
	if u.Purpose == "" || k.Purpose != u.Purpose {
		return false
	}
	if k.Scope == nil {
		return true
	}
	if len(k.Scope.Environments) > 0 && !inList(k.Scope.Environments, u.Environment) {
		return false
	}
	if len(k.Scope.Tenants) > 0 && !inList(k.Scope.Tenants, u.Tenant) {
		return false
	}
	if checkNamespace && len(k.Scope.ArtifactNamespaces) > 0 {
		for _, ns := range k.Scope.ArtifactNamespaces {
			if u.SubjectName != "" && (u.SubjectName == ns || strings.HasPrefix(u.SubjectName, strings.TrimSuffix(ns, "/")+"/")) {
				return true
			}
		}
		return false
	}
	return true
}

// KeysFor returns the keys of trusted that may be used for u (namespace scope is checked only when u.SubjectName is set).
func KeysFor(trusted []TrustedKey, u KeyUse) []TrustedKey {
	var out []TrustedKey
	for _, k := range trusted {
		if k.permits(u, u.SubjectName != "") {
			out = append(out, k)
		}
	}
	return out
}

// PermitsSubject reports whether the trusted key with this id may speak for the signed subject name of u.
func PermitsSubject(trusted []TrustedKey, keyID string, u KeyUse) bool {
	for _, k := range trusted {
		if k.ID == keyID {
			return k.permits(u, true)
		}
	}
	return false
}

// VerifyDSSEFor is the verification entry point for policy decisions: only keys whose purpose (and environment/tenant scope) fits u take part,
// so a key trusted for one purpose can never satisfy another. The threshold counts only those keys.
func (v *Verifier) VerifyDSSEFor(env DSSEEnvelope, trusted []TrustedKey, u KeyUse, expectPayloadType string, threshold int, now time.Time) (DSSEResult, error) {
	keys := KeysFor(trusted, KeyUse{Purpose: u.Purpose, Environment: u.Environment, Tenant: u.Tenant})
	if len(keys) == 0 {
		return DSSEResult{}, fmt.Errorf("no trusted key with purpose %q is configured for this environment/tenant", u.Purpose)
	}
	return v.VerifyDSSE(env, keys, expectPayloadType, threshold, now)
}

func (k TrustedKey) activeAt(now time.Time) (bool, error) {
	for _, b := range []struct {
		v     string
		after bool
	}{{k.NotBefore, false}, {k.NotAfter, true}} {
		if b.v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, b.v)
		if err != nil {
			return false, fmt.Errorf("trusted key %q: invalid validity bound %q", k.ID, b.v)
		}
		if (b.after && now.After(t)) || (!b.after && now.Before(t)) {
			return false, nil
		}
	}
	return true, nil
}

// DSSEResult is what a successful verification proves: this payload, of this type, was signed by this trusted key.
type DSSEResult struct {
	KeyID string
	// KeyIDs are all distinct trusted keys that verified (KeyID is the lowest of them).
	KeyIDs  []string
	Payload []byte
}

const (
	maxDSSESignatures = 16
	maxDSSEPayload    = 1 << 20 // 1 MiB of base64 text is far more than any statement needs
	maxTrustedKeys    = 64
)

// PAE is the DSSE pre-authentication encoding of https://github.com/secure-systems-lab/dsse/blob/master/protocol.md:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body, lengths in bytes, decimal, no leading zeros.
func PAE(payloadType string, payload []byte) []byte {
	head := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(head), payload...)
}

// decodeBase64 accepts the two alphabets the DSSE spec allows, padded, canonical, without any whitespace (Go's decoder silently skips CR/LF
// and ignores non-zero trailing bits unless told otherwise; both would give one signature several textual forms).
func decodeBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("whitespace in base64")
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.Strict().DecodeString(s)
}

func parseTrustedKey(k TrustedKey) (crypto.PublicKey, error) {
	pub, err := parsePublicKeyPEM(k.PublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("trusted key %q: %w", k.ID, err)
	}
	switch k.Algorithm {
	case AlgEd25519:
		if pk, ok := pub.(ed25519.PublicKey); ok {
			return pk, nil
		}
	case AlgECDSAP256:
		if pk, ok := pub.(*ecdsa.PublicKey); ok && pk.Curve == elliptic.P256() {
			return pk, nil
		}
	default:
		return nil, fmt.Errorf("trusted key %q: unsupported DSSE algorithm %q", k.ID, k.Algorithm)
	}
	return nil, fmt.Errorf("trusted key %q: the PEM key does not match the declared algorithm %q", k.ID, k.Algorithm)
}

func verifyPAE(alg string, pub crypto.PublicKey, pae, sig []byte) bool {
	switch alg {
	case AlgEd25519:
		pk := pub.(ed25519.PublicKey)
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(pk, pae, sig)
	case AlgECDSAP256:
		h := sha256.Sum256(pae)
		return ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), h[:], sig)
	}
	return false
}

// VerifyDSSE verifies a DSSE envelope strictly according to the protocol: the signature is checked over PAE(payloadType, payload) with
// the scheme of a TRUSTED key; the payload type must be exactly the expected one. A signature whose keyid names another trusted key is not
// tried against this one. At least `threshold` DISTINCT trusted keys (distinct key material, not distinct ids or repeated signatures) must verify.
// Keys outside their validity window are not used. The result carries the verified payload so the caller can bind it to the artifact.
func (v *Verifier) VerifyDSSE(env DSSEEnvelope, trusted []TrustedKey, expectPayloadType string, threshold int, now time.Time) (DSSEResult, error) {
	if expectPayloadType == "" || env.PayloadType != expectPayloadType {
		return DSSEResult{}, fmt.Errorf("dsse payloadType %q is not the expected %q", env.PayloadType, expectPayloadType)
	}
	if threshold < 1 {
		threshold = 1
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > maxDSSESignatures {
		return DSSEResult{}, errors.New("dsse envelope must contain between 1 and 16 signatures")
	}
	if len(trusted) == 0 || len(trusted) > maxTrustedKeys {
		return DSSEResult{}, errors.New("no trusted dsse keys are configured (or too many)")
	}
	if len(env.Payload) > maxDSSEPayload {
		return DSSEResult{}, errors.New("dsse payload is too large")
	}
	payload, err := decodeBase64(env.Payload)
	if err != nil {
		return DSSEResult{}, errors.New("dsse payload is not canonical base64")
	}
	pae := PAE(env.PayloadType, payload)
	keys := make([]crypto.PublicKey, len(trusted))
	active := make([]bool, len(trusted))
	for i, k := range trusted {
		if keys[i], err = parseTrustedKey(k); err != nil {
			return DSSEResult{}, err
		}
		if active[i], err = k.activeAt(now); err != nil {
			return DSSEResult{}, err
		}
	}
	verified := map[string]string{} // key material -> trusted key id
	for _, se := range env.Signatures {
		sig, err := decodeBase64(se.Sig)
		if err != nil {
			continue // an undecodable signature never verifies; there is no raw/hex fallback
		}
		for i, k := range trusted {
			if !active[i] || (se.KeyID != "" && se.KeyID != k.ID) {
				continue
			}
			if verifyPAE(k.Algorithm, keys[i], pae, sig) {
				der, _ := x509.MarshalPKIXPublicKey(keys[i])
				verified[string(der)] = k.ID
			}
		}
	}
	if len(verified) < threshold {
		return DSSEResult{}, fmt.Errorf("%d distinct trusted signature(s) verified, %d required", len(verified), threshold)
	}
	first := ""
	var ids []string
	for _, id := range verified {
		ids = append(ids, id)
		if first == "" || id < first {
			first = id
		}
	}
	sort.Strings(ids)
	return DSSEResult{KeyID: first, KeyIDs: ids, Payload: payload}, nil
}

// StatementSubjectDigest checks that a verified in-toto statement is about exactly this artifact digest ("sha256:<hex>" or "<hex>").
func StatementSubjectDigest(payload []byte, artifactDigest string) error {
	if err := rejectDuplicateKeys(payload); err != nil {
		return err
	}
	var st struct {
		Type    string `json:"_type"`
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(payload, &st); err != nil {
		return fmt.Errorf("in-toto statement is not valid JSON: %w", err)
	}
	if !strings.HasPrefix(st.Type, "https://in-toto.io/Statement/") {
		return fmt.Errorf("payload is not an in-toto statement (_type %q)", st.Type)
	}
	want := strings.ToLower(strings.TrimPrefix(artifactDigest, "sha256:"))
	if len(want) != 64 {
		return errors.New("artifact digest is not a sha256 digest")
	}
	for _, sub := range st.Subject {
		if strings.ToLower(sub.Digest["sha256"]) == want {
			return nil
		}
	}
	return errors.New("signed statement does not name this artifact digest")
}

// VerifySigstore verifies a Sigstore bundle signature over the given artifact digest against a public key or certificate.
func (v *Verifier) pinned(pub crypto.PublicKey) bool {
	if v.TrustRoots == nil {
		return false
	}
	want, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return false
	}
	for _, k := range v.TrustRoots.TrustedPublicKeys {
		if got, err := x509.MarshalPKIXPublicKey(k); err == nil && string(got) == string(want) {
			return true
		}
	}
	return false
}

func (v *Verifier) VerifySigstore(bundle SigstoreBundle, artifactDigest string, trustedIdentities []string) error {
	var pubKey crypto.PublicKey
	var err error
	var certIdentities []string

	if bundle.VerificationMaterial.X509CertPem != "" {
		cert, parseErr := parseCertificatePEM(bundle.VerificationMaterial.X509CertPem)
		if parseErr != nil {
			return fmt.Errorf("parse x509 cert: %w", parseErr)
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return errors.New("certificate is expired or not yet valid")
		}
		if v.TrustRoots == nil || v.TrustRoots.FulcioRoots == nil {
			return errors.New("no Fulcio trust root configured: a certificate cannot be verified")
		}
		if len(trustedIdentities) == 0 {
			return errors.New("a certificate-based bundle needs pinned trusted_identities")
		}
		opts := x509.VerifyOptions{
			Roots:     v.TrustRoots.FulcioRoots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if _, verifyErr := cert.Verify(opts); verifyErr != nil {
			return fmt.Errorf("certificate failed trust root chain verification: %w", verifyErr)
		}
		pubKey = cert.PublicKey
		if len(cert.EmailAddresses) > 0 {
			certIdentities = append(certIdentities, cert.EmailAddresses...)
		}
		if len(cert.URIs) > 0 {
			for _, u := range cert.URIs {
				certIdentities = append(certIdentities, u.String())
			}
		}
		if len(cert.DNSNames) > 0 {
			certIdentities = append(certIdentities, cert.DNSNames...)
		}
		if cert.Subject.CommonName != "" {
			certIdentities = append(certIdentities, cert.Subject.CommonName)
		}
	} else if bundle.VerificationMaterial.PublicKeyPem != "" {
		pubKey, err = parsePublicKeyPEM(bundle.VerificationMaterial.PublicKeyPem)
		if err != nil {
			return fmt.Errorf("parse sigstore public key: %w", err)
		}
		// A key that arrives inside the evidence proves nothing: it must be one the operator pinned.
		if !v.pinned(pubKey) {
			return errors.New("the bundle's public key is not a pinned trusted key")
		}
	} else {
		return errors.New("sigstore bundle missing verification material")
	}

	sigBytes, err := decodeBase64(bundle.MessageSignature.Signature)
	if err != nil {
		return errors.New("sigstore signature is not canonical base64")
	}
	digestBytes, err := hex.DecodeString(strings.TrimPrefix(artifactDigest, "sha256:"))
	if err != nil || len(digestBytes) != sha256.Size {
		return errors.New("artifact digest is not a sha256 digest")
	}

	if err := verifySignature(pubKey, digestBytes, sigBytes); err != nil {
		return fmt.Errorf("sigstore signature verification failed: %w", err)
	}

	if len(trustedIdentities) > 0 {
		if len(certIdentities) == 0 {
			return errors.New("trusted_identities policy specified but no x509 SAN certificate identities present in bundle")
		}
		matched := false
		for _, certId := range certIdentities {
			for _, trustedId := range trustedIdentities {
				if matchIdentity(certId, trustedId) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return fmt.Errorf("sigstore signer identity %v not in trusted identities list %v", certIdentities, trustedIdentities)
		}
	}
	return nil
}

func matchIdentity(certId, trustedId string) bool {
	if certId == trustedId {
		return true
	}
	if strings.HasSuffix(trustedId, "*") {
		prefix := strings.TrimSuffix(trustedId, "*")
		if strings.HasPrefix(certId, prefix) {
			return true
		}
	}
	if ok, _ := pathMatch(trustedId, certId); ok {
		return true
	}
	return false
}

func pathMatch(pattern, name string) (bool, error) {
	if strings.Contains(pattern, "*") {
		parts := strings.Split(pattern, "*")
		if len(parts) == 2 {
			return strings.HasPrefix(name, parts[0]) && strings.HasSuffix(name, parts[1]), nil
		}
	}
	return pattern == name, nil
}

// VerifyGitHubAttestation verifies in-toto GitHub provenance assertions. Fail closed: the statement must carry a certificate that chains to the
// configured GitHub attestation roots, name this very artifact digest, and come from a builder the policy pinned. Caller-supplied JSON alone is not provenance.
func (v *Verifier) VerifyGitHubAttestation(att GitHubAttestation, expectedDigest string, trustedBuilders []string) error {
	norm := func(d string) string { return strings.ToLower(strings.TrimPrefix(d, "sha256:")) }
	if len(norm(att.SubjectDigest)) != 64 || norm(att.SubjectDigest) != norm(expectedDigest) {
		return fmt.Errorf("attestation subject digest %s does not match expected %s", att.SubjectDigest, expectedDigest)
	}
	if len(trustedBuilders) == 0 || !slices.Contains(trustedBuilders, att.Builder.ID) {
		return fmt.Errorf("attestation builder %q is not a pinned trusted builder", att.Builder.ID)
	}
	if att.Certificate == "" {
		return errors.New("attestation carries no certificate")
	}
	if v.TrustRoots == nil || v.TrustRoots.GitHubAttestationRoots == nil {
		return errors.New("no GitHub attestation trust root configured")
	}
	block, _ := pem.Decode([]byte(att.Certificate))
	if block == nil {
		return errors.New("invalid github attestation certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse github attestation certificate: %w", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{CurrentTime: time.Now(), Roots: v.TrustRoots.GitHubAttestationRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return fmt.Errorf("github attestation certificate chain verification failed: %w", err)
	}
	return nil
}

func parsePublicKeyPEM(pemStr string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid PEM data")
	}
	if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported public key format")
}

func parseCertificatePEM(pemStr string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid certificate PEM data")
	}
	return x509.ParseCertificate(block.Bytes)
}

func verifySignature(pubKey crypto.PublicKey, hashed []byte, sig []byte) error {
	switch k := pubKey.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, hashed, sig) {
			return nil
		}
		return errors.New("ecdsa signature verification failed")
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, hashed, sig)
	case ed25519.PublicKey:
		if ed25519.Verify(k, hashed, sig) {
			return nil
		}
		return errors.New("ed25519 signature verification failed")
	default:
		return errors.New("unsupported public key type")
	}
}

// rejectDuplicateKeys makes the statement unambiguous: Go keeps the last of two equal keys, other parsers the first, so a statement with two
// "subject" members could show a verifier one artifact and a consumer another.
func rejectDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k := kt.(string)
				if seen[k] {
					return fmt.Errorf("in-toto statement has the duplicate member %q", k)
				}
				seen[k] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(); err != nil {
		return fmt.Errorf("in-toto statement is not valid JSON: %w", err)
	}
	return nil
}
