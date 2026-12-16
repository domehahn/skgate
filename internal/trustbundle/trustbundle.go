// Package trustbundle implements the production bootstrap and update of skgate's trust registry (the trusted evidence, builder, approver and
// evaluation-verifier keys), docs/TRUST_REGISTRY.md.
//
// There is no trust on first use. The only thing an operator pins out of band is one or more ROOT public keys (--trust-root-key-file). The registry
// itself is a DSSE bundle (application/vnd.skgate.trust-registry.v1+json) signed by such a root key. A bundle is accepted only if
//
//   - its signature verifies under a pinned root key, and it is not expired,
//   - its version is strictly greater than the version recorded in the persistent state (rollback protection: an old, still validly signed bundle,
//     for example one that still trusts a key since removed, is refused),
//   - its previous_digest is the digest of the bundle currently recorded (a chain: no fork, no skipped or substituted predecessor),
//   - for the very first bundle: there is no state AND the operator passed --trust-genesis explicitly, AND version is 1 with an empty previous digest.
//
// The state is written atomically (temp file, fsync, rename, directory fsync) only after everything verified.
package trustbundle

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
	"path/filepath"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

const (
	PayloadType   = "application/vnd.skgate.trust-registry.v1+json"
	SchemaVersion = "skgate.trust-registry/v1"
)

// Bundle is the signed content.
type Bundle struct {
	SchemaVersion  string                   `json:"schema_version"`
	Version        int64                    `json:"version"`
	PreviousDigest string                   `json:"previous_digest"`
	IssuedAt       string                   `json:"issued_at"`
	ExpiresAt      string                   `json:"expires_at"`
	TrustedKeys    []attestation.TrustedKey `json:"trusted_keys"`
	ApproverKeys   []attestation.TrustedKey `json:"approver_keys,omitempty"`
}

// State is what the gate remembers between starts.
type State struct {
	Version   int64  `json:"version"`
	Digest    string `json:"digest"`
	UpdatedAt string `json:"updated_at"`
}

// Verified is an accepted-in-principle bundle: signature, expiry and structure are checked; Apply decides version and chain.
type Verified struct {
	Bundle Bundle
	Digest string // sha256 of the exact signed payload bytes
	RootID string
}

// ParseRootKeys reads hex Ed25519 public keys, one per line.
func ParseRootKeys(b []byte) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, ln := range bytes.Split(b, []byte("\n")) {
		ln = bytes.TrimSpace(ln)
		if len(ln) == 0 || ln[0] == '#' {
			continue
		}
		raw, err := hex.DecodeString(string(ln))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("root key file: every line must be a hex-encoded 32-byte Ed25519 public key")
		}
		out = append(out, ed25519.PublicKey(raw))
	}
	if len(out) == 0 {
		return nil, errors.New("root key file holds no key")
	}
	return out, nil
}

// Verify checks the envelope against the pinned root keys. One valid root signature suffices; a signature by any other key does not count.
func Verify(env attestation.DSSEEnvelope, roots []ed25519.PublicKey, now time.Time) (*Verified, error) {
	if len(roots) == 0 {
		return nil, errors.New("no root key is pinned (--trust-root-key-file): a trust registry is never accepted on first use")
	}
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("payloadType %q is not a trust registry (%s)", env.PayloadType, PayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("payload is not canonical base64")
	}
	rootID := ""
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, r := range roots {
			if ed25519.Verify(r, attestation.PAE(PayloadType, raw), sig) {
				rootID = hex.EncodeToString(r)[:16]
			}
		}
	}
	if rootID == "" {
		return nil, errors.New("the bundle is not signed by a pinned root key")
	}
	if err := attestation.RejectDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if b.SchemaVersion != SchemaVersion || b.Version < 1 {
		return nil, errors.New("unsupported bundle schema or version")
	}
	iss, e1 := time.Parse(time.RFC3339, b.IssuedAt)
	exp, e2 := time.Parse(time.RFC3339, b.ExpiresAt)
	if e1 != nil || e2 != nil || !exp.After(iss) || iss.After(now.Add(5*time.Minute)) {
		return nil, errors.New("bundle validity window is malformed or in the future")
	}
	if !now.Before(exp) {
		return nil, fmt.Errorf("the trust registry expired at %s: obtain a newer signed bundle", exp.UTC().Format(time.RFC3339))
	}
	if len(b.TrustedKeys) == 0 {
		return nil, errors.New("bundle trusts no key")
	}
	sum := sha256.Sum256(raw)
	return &Verified{Bundle: b, Digest: "sha256:" + hex.EncodeToString(sum[:]), RootID: rootID}, nil
}

// LoadState reads the persistent state; a missing file is (nil, nil).
func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || s.Version < 1 || s.Digest == "" {
		return nil, errors.New("trust state is corrupt: refusing to start (restore it from a backup or re-bootstrap deliberately)")
	}
	return &s, nil
}

// Accept applies version, chain and genesis rules and, only when all hold, persists the new state atomically.
func Accept(v *Verified, statePath string, genesis bool, now time.Time) error {
	cur, err := LoadState(statePath)
	if err != nil {
		return err
	}
	switch {
	case cur == nil && !genesis:
		return errors.New("there is no trust state and --trust-genesis was not given: the first trust registry must be installed deliberately, never implicitly")
	case cur == nil:
		if v.Bundle.Version != 1 || v.Bundle.PreviousDigest != "" {
			return errors.New("a genesis bundle must have version 1 and no previous digest")
		}
	case v.Bundle.Version == cur.Version && v.Digest == cur.Digest:
		return nil // the same bundle again (a restart, also of a unit that always passes --trust-genesis)
	case genesis:
		return errors.New("--trust-genesis is only valid when there is no trust state (or for the very bundle that is installed)")
	case v.Bundle.Version <= cur.Version:
		return fmt.Errorf("rollback refused: bundle version %d is not newer than the installed version %d", v.Bundle.Version, cur.Version)
	case v.Bundle.PreviousDigest != cur.Digest:
		return errors.New("the bundle does not chain to the installed registry (previous_digest differs): refusing a fork or a skipped update")
	}
	return writeState(statePath, State{Version: v.Bundle.Version, Digest: v.Digest, UpdatedAt: now.UTC().Format(time.RFC3339)})
}

func writeState(path string, s State) error {
	b, _ := json.Marshal(s)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".trust-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Sign creates a signed bundle (used by the key ceremony tooling and tests; skgate itself never signs a registry).
func Sign(root ed25519.PrivateKey, b Bundle) (attestation.DSSEEnvelope, error) {
	b.SchemaVersion = SchemaVersion
	raw, err := json.Marshal(b)
	if err != nil {
		return attestation.DSSEEnvelope{}, err
	}
	sig := ed25519.Sign(root, attestation.PAE(PayloadType, raw))
	return attestation.DSSEEnvelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []attestation.DSSESignature{{KeyID: "root", Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}
