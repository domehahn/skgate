// Package contract implements Decision Contract v1 (docs/DECISION_CONTRACT.md): the signed ALLOW decision skgate hands to skrun.
//
// The decision is a DSSE envelope. The signature covers PAE(PayloadType, payload) where payload is the exact byte string carried (base64) in
// the envelope; a verifier checks those raw bytes and only then parses them. Nothing is re-marshalled, so there is no canonicalization to
// disagree about.
package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

const (
	PayloadType   = "application/vnd.skgate.decision.v1+json"
	SchemaVersion = "skgate.decision/v1"
	AudienceSkrun = "skrun"
	// RuntimePolicySchema is the schema_version of skrun's policy.Policy that RuntimePolicy mirrors.
	RuntimePolicySchema = "1.0.0"
	// MaxLifetime is the longest validity a verifier accepts (skrun enforces the same bound).
	MaxLifetime = 7 * 24 * time.Hour
)

// RuntimePolicy has exactly the shape (and JSON names) of skrun's policy.Policy fields that skgate sets.
type RuntimePolicy struct {
	SchemaVersion       string   `json:"schema_version"`
	ArtifactDigest      string   `json:"artifact_digest"`
	AllowedCommands     []string `json:"allowed_commands"`
	AllowedSecrets      []string `json:"allowed_secrets"`
	AllowWorkspaceWrite bool     `json:"allow_workspace_write"`
	AllowNetwork        bool     `json:"allow_network"`
	TimeoutSeconds      int      `json:"timeout_seconds"`
	MaxOutputBytes      int64    `json:"max_output_bytes"`
}

// Payload is the signed content of a decision.
type Payload struct {
	SchemaVersion  string `json:"schema_version"`
	DecisionID     string `json:"decision_id"`
	Decision       string `json:"decision"`
	Environment    string `json:"environment"`
	Tenant         string `json:"tenant,omitempty"`
	Audience       string `json:"audience"`
	ArtifactDigest string `json:"artifact_digest"`
	// PackageDigest is the digest of the package archive (.tgz) the decision was admitted for, present when ArtifactDigest is the tree digest of
	// its unpacked contents (skil subject.tree_digest). Omitted when both are the same thing.
	PackageDigest  string        `json:"package_digest,omitempty"`
	PolicyName     string        `json:"policy_name"`
	PolicyDigest   string        `json:"policy_digest"`
	EvidenceDigest string        `json:"evidence_digest,omitempty"`
	IssuedAt       string        `json:"issued_at"`
	ExpiresAt      string        `json:"expires_at"`
	IssuedBy       string        `json:"issued_by"`
	KeyID          string        `json:"key_id"`
	RuntimePolicy  RuntimePolicy `json:"runtime_policy"`
}

// SignStatement signs a store-integrity statement (epoch records, chain anchors) with the decision key. The domain string separates these
// signatures from DSSE decision envelopes: a signature over a statement is never valid as anything else, and the other way round.
func (s *Signer) SignStatement(domain string, msg []byte) []byte {
	return ed25519.Sign(s.priv, statementBytes(domain, msg))
}

// VerifyStatement checks a signature made by SignStatement.
func VerifyStatement(pub ed25519.PublicKey, domain string, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, statementBytes(domain, msg), sig)
}

func statementBytes(domain string, msg []byte) []byte {
	return append([]byte("skgate-statement/v1\x00"+domain+"\x00"), msg...)
}

// Signer holds the Ed25519 decision key.
type Signer struct {
	priv   ed25519.PrivateKey
	issuer string
	keyID  string
}

// KeyID is "sha256:<hex of the raw public key>", the same convention skil uses.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func NewSigner(priv ed25519.PrivateKey, issuer string) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("decision key must be a 64-byte Ed25519 private key")
	}
	if strings.TrimSpace(issuer) == "" {
		issuer = "skgate-admission-plane"
	}
	return &Signer{priv: priv, issuer: issuer, keyID: KeyID(priv.Public().(ed25519.PublicKey))}, nil
}

// LoadSigner reads a hex-encoded Ed25519 private key (64-byte key or 32-byte seed). The file must not be accessible to group or others.
func LoadSigner(path, issuer string) (*Signer, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("decision key: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("decision key: not a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("decision key %s must not be readable by group or others (mode %o); use chmod 600", path, st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("decision key: %w", err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("decision key: not hex-encoded")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return NewSigner(ed25519.NewKeyFromSeed(b), issuer)
	case ed25519.PrivateKeySize:
		return NewSigner(ed25519.PrivateKey(b), issuer)
	}
	return nil, errors.New("decision key: want a 32-byte seed or 64-byte Ed25519 private key in hex")
}

func (s *Signer) PublicKey() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }
func (s *Signer) Issuer() string               { return s.issuer }
func (s *Signer) KeyID() string                { return s.keyID }

// PublicKeyHex is the value skrun's --skgate-key-file holds.
func (s *Signer) PublicKeyHex() string {
	return hex.EncodeToString(s.priv.Public().(ed25519.PublicKey))
}

// Sign wraps the payload in a DSSE envelope. IssuedBy and KeyID of the payload are set from the signer.
func (s *Signer) Sign(p Payload) (attestation.DSSEEnvelope, error) {
	p.SchemaVersion = SchemaVersion
	p.IssuedBy = s.issuer
	p.KeyID = s.keyID
	if p.Audience == "" {
		p.Audience = AudienceSkrun
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return attestation.DSSEEnvelope{}, err
	}
	sig := ed25519.Sign(s.priv, attestation.PAE(PayloadType, raw))
	return attestation.DSSEEnvelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(raw),
		Signatures:  []attestation.DSSESignature{{KeyID: s.keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// Verify is the reference verifier (skrun implements the same steps independently). It checks the signature over the raw payload bytes,
// then parses them strictly, then the validity window. It does not know the environment or artifact; the caller compares those.
func Verify(env attestation.DSSEEnvelope, pub ed25519.PublicKey, now time.Time) (Payload, error) {
	var zero Payload
	if len(pub) != ed25519.PublicKeySize {
		return zero, errors.New("no decision public key")
	}
	if env.PayloadType != PayloadType {
		return zero, fmt.Errorf("payloadType %q is not %q", env.PayloadType, PayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return zero, errors.New("payload is not canonical base64")
	}
	ok := false
	for _, se := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(se.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, attestation.PAE(PayloadType, raw), sig) {
			ok = true
			break
		}
	}
	if !ok {
		return zero, errors.New("no valid signature")
	}
	if err := attestation.RejectDuplicateKeys(raw); err != nil {
		return zero, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p Payload
	if err := dec.Decode(&p); err != nil {
		return zero, fmt.Errorf("payload: %w", err)
	}
	if p.SchemaVersion != SchemaVersion || p.Decision != "ALLOW" {
		return zero, errors.New("payload is not a v1 ALLOW decision")
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return zero, errors.New("expires_at is not RFC 3339")
	}
	if !now.Before(exp) {
		return zero, errors.New("decision has expired")
	}
	return p, nil
}
