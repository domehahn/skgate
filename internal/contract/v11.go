package contract

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
)

// Decision Contract v1.1 (docs/DECISION_CONTRACT.md, "v1.1"): the v1 payload plus what the gate that signed it IS. It is signed with the same
// decision key next to the v1 envelope, under its own payload type, so a v1 verifier (skrun, skpm) is untouched and a verifier that needs to tell a
// production decision from a non-production one (ADP, skvault) checks this envelope instead:
//
//	production   true only when skgate runs with --production (an environment NAMED production on a non-production gate is false)
//	gate_id      the configured identity of the gate (--gate-id); production requires one
//	key_custody  where the decision key lives: "openbao-transit" in production (D8), "file" or "memory" elsewhere
const (
	PayloadTypeV11   = "application/vnd.skgate.decision.v1.1+json"
	SchemaVersionV11 = "skgate.decision/v1.1"
)

// PayloadV11 is the signed content of a v1.1 decision: every v1 member (same names, same meaning) plus the gate's mode.
type PayloadV11 struct {
	Payload
	Production bool   `json:"production"`
	GateID     string `json:"gate_id"`
	KeyCustody string `json:"key_custody"`
}

// SignV11 signs the v1.1 form of a decision. SchemaVersion, IssuedBy, KeyID, KeyCustody and the default audience are set from the signer.
func (s *Signer) SignV11(p Payload, production bool, gateID string) (attestation.DSSEEnvelope, error) {
	if gateID == "" {
		return attestation.DSSEEnvelope{}, errors.New("decision v1.1: a gate id is required")
	}
	p.SchemaVersion = SchemaVersionV11
	p.IssuedBy = s.issuer
	p.KeyID = s.keyID
	if p.Audience == "" {
		p.Audience = AudienceSkrun
	}
	return s.SignPayload(PayloadTypeV11, PayloadV11{Payload: p, Production: production, GateID: gateID, KeyCustody: s.Custody()})
}

// V11Requirements are what a consumer demands of the gate beyond a valid signature.
type V11Requirements struct {
	// RequireProduction refuses a decision of a gate that did not run in production mode, and one whose key was not in a key custody service.
	RequireProduction bool
	// GateIDs, when not empty, are the gate ids the consumer accepts.
	GateIDs []string
}

// VerifyV11 is the reference verifier of a v1.1 decision: signature over the raw bytes, strict parse, ALLOW, validity window, and the gate
// requirements. Environment and artifact are the caller's to compare, as for v1.
func VerifyV11(env attestation.DSSEEnvelope, pub ed25519.PublicKey, now time.Time, req V11Requirements) (PayloadV11, error) {
	var zero PayloadV11
	if len(pub) != ed25519.PublicKeySize {
		return zero, errors.New("no decision public key")
	}
	if env.PayloadType != PayloadTypeV11 {
		return zero, fmt.Errorf("payloadType %q is not %q", env.PayloadType, PayloadTypeV11)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return zero, errors.New("payload is not canonical base64")
	}
	ok := false
	for _, se := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(se.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, attestation.PAE(PayloadTypeV11, raw), sig) {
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
	var p PayloadV11
	if err := dec.Decode(&p); err != nil {
		return zero, fmt.Errorf("payload: %w", err)
	}
	if p.SchemaVersion != SchemaVersionV11 || p.Decision != "ALLOW" {
		return zero, errors.New("payload is not a v1.1 ALLOW decision")
	}
	if err := CheckArtifactKind(p.ArtifactKind); err != nil {
		return zero, err
	}
	if p.KeyID != KeyID(pub) {
		return zero, errors.New("decision names another signing key")
	}
	if p.GateID == "" {
		return zero, errors.New("decision names no gate")
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return zero, errors.New("expires_at is not RFC 3339")
	}
	if !now.Before(exp) {
		return zero, errors.New("decision has expired")
	}
	if req.RequireProduction {
		if !p.Production {
			return zero, errors.New("decision was made by a NON-production gate")
		}
		if p.KeyCustody != CustodyTransit {
			return zero, fmt.Errorf("production decision signed with a %q key, not a key custody service", p.KeyCustody)
		}
	}
	if len(req.GateIDs) > 0 {
		found := false
		for _, g := range req.GateIDs {
			found = found || g == p.GateID
		}
		if !found {
			return zero, fmt.Errorf("decision is from gate %q, which this consumer does not accept", p.GateID)
		}
	}
	return p, nil
}
