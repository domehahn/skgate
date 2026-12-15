package admission

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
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
func verifyApproval(v *attestation.Verifier, env attestation.DSSEEnvelope, p policy.Policy, policyDigest, subjectDigest, environment, tenant, capability, requester string, now time.Time) error {
	if requester == "" {
		return errors.New("the requester is unknown, so separation of duties cannot be checked")
	}
	res, err := v.VerifyDSSEFor(env, p.ApproverSet(), attestation.KeyUse{Purpose: attestation.PurposeApprover, Environment: environment, Tenant: tenant}, ApprovalPayloadType, 1, now)
	if err != nil {
		return err
	}
	if err := attestation.RejectDuplicateKeys(res.Payload); err != nil {
		return err
	}
	var ap ApprovalPayload
	dec := json.NewDecoder(bytes.NewReader(res.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ap); err != nil {
		return fmt.Errorf("approval payload: %w", err)
	}
	switch {
	case ap.ApprovalID == "":
		return errors.New("approval has no approval_id")
	case ap.SubjectDigest != subjectDigest:
		return errors.New("approval is for another artifact digest")
	case ap.Environment == "" || ap.Environment != environment:
		return errors.New("approval is not bound to this environment")
	case ap.Capability != capability:
		return errors.New("approval is for another capability")
	case ap.PolicyDigest == "" || ap.PolicyDigest != policyDigest:
		return errors.New("approval was granted under another policy")
	case ap.ExpiresAt.IsZero() || !now.Before(ap.ExpiresAt):
		return errors.New("approval is expired or has no expiry")
	case ap.ApprovedAt.IsZero() || ap.ApprovedAt.After(now.Add(evidenceClockSkew)) || !ap.ApprovedAt.Before(ap.ExpiresAt):
		return errors.New("approval has an invalid approved_at")
	case res.KeyID == requester:
		return errors.New("the approver is the requester: separation of duties")
	}
	return nil
}
