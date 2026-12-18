package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
)

// ApprovalPayloadType is the DSSE payloadType of a signed approval record.
const ApprovalPayloadType = "application/vnd.skgate.approval.v1+json"

// ApprovalPayload is the signed content of an approval. It is bound to one artifact digest, one environment, one capability and the exact
// policy (by digest) it was granted under; the approver is the policy's approver key that signed it, not a name inside the payload.
type ApprovalPayload struct {
	ApprovalID    string    `json:"approval_id"`
	SubjectDigest string    `json:"subject_digest"`
	Environment   string    `json:"environment"`
	Capability    string    `json:"capability"`
	PolicyDigest  string    `json:"policy_digest"`
	ApprovedAt    time.Time `json:"approved_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// SignApproval creates the DSSE envelope for an approval (used by approver tooling and tests).
func SignApproval(p ApprovalPayload, priv ed25519.PrivateKey, keyID string) (attestation.DSSEEnvelope, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return attestation.DSSEEnvelope{}, err
	}
	sig := ed25519.Sign(priv, attestation.PAE(ApprovalPayloadType, raw))
	return attestation.DSSEEnvelope{
		PayloadType: ApprovalPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(raw),
		Signatures:  []attestation.DSSESignature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// verifyApproval returns nil only for a signed approval that: verifies against policy.capabilities.approver_keys, names exactly this
// digest, environment, capability and policy digest, is inside its validity window, and was not signed by the requester themself.
// On success it also returns the approver key id that signed it (the revocation identifier "key:<id>").
func verifyApproval(v *attestation.Verifier, env attestation.DSSEEnvelope, p policy.Policy, policyDigest, subjectDigest, environment, tenant, capability, requester string, now time.Time) (string, error) {
	if requester == "" {
		return "", errors.New("the requester is unknown, so separation of duties cannot be checked")
	}
	res, err := v.VerifyDSSEFor(env, p.ApproverSet(), attestation.KeyUse{Purpose: attestation.PurposeApprover, Environment: environment, Tenant: tenant}, ApprovalPayloadType, 1, now)
	if err != nil {
		return "", err
	}
	if err := attestation.RejectDuplicateKeys(res.Payload); err != nil {
		return "", err
	}
	var ap ApprovalPayload
	dec := json.NewDecoder(bytes.NewReader(res.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ap); err != nil {
		return "", fmt.Errorf("approval payload: %w", err)
	}
	var bad string
	switch {
	case ap.ApprovalID == "":
		bad = "approval has no approval_id"
	case ap.SubjectDigest != subjectDigest:
		bad = "approval is for another artifact digest"
	case ap.Environment == "" || ap.Environment != environment:
		bad = "approval is not bound to this environment"
	case ap.Capability != capability:
		bad = "approval is for another capability"
	case ap.PolicyDigest == "" || ap.PolicyDigest != policyDigest:
		bad = "approval was granted under another policy"
	case ap.ExpiresAt.IsZero() || !now.Before(ap.ExpiresAt):
		bad = "approval is expired or has no expiry"
	case ap.ApprovedAt.IsZero() || ap.ApprovedAt.After(now.Add(evidenceClockSkew)) || !ap.ApprovedAt.Before(ap.ExpiresAt):
		bad = "approval has an invalid approved_at"
	case res.KeyID == requester:
		bad = "the approver is the requester: separation of duties"
	}
	if bad != "" {
		return "", errors.New(bad)
	}
	return res.KeyID, nil
}

// ApprovalRevocationPrefix is the revocation-ledger prefix of an approval: "approval:<ApprovalDigest>".
const ApprovalRevocationPrefix = "approval:"

// errApprovalRevoked marks an approval that verifies but whose digest or approver key has been revoked.
var errApprovalRevoked = errors.New("the approval, or the approver key that signed it, has been revoked")

// ApprovalDigest is the identity of a signed approval in the revocation ledger: "sha256:<hex>" of its DSSE payload bytes (the signed content, not
// the envelope, so a re-encoded or re-signed envelope of the same approval has the same digest).
func ApprovalDigest(env attestation.DSSEEnvelope) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", fmt.Errorf("approval payload is not base64: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
