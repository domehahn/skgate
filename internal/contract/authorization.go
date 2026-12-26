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

// Two different things are signed with the decision key, under DISTINCT payload types so one can never be presented as the other:
//
//	A) the admission decision (PayloadType): "this artifact digest may be admitted to this environment". Reusable, long-lived, and it does NOT
//	   authorise any execution by itself.
//	B) the execution authorization (AuthorizationPayloadType): "this run, of this admitted artifact, may execute these commands, once, until
//	   <short expiry>". Issued per run, consumed atomically by skgate before the runtime starts.
//
// Status answers and consumption results are signed too (StatusPayloadType, ConsumptionPayloadType) so a verifier does not have to trust the
// transport for them.
const (
	AuthorizationPayloadType   = "application/vnd.skgate.execution-authorization.v1+json"
	AuthorizationSchemaVersion = "skgate.execution-authorization/v1"
	StatusPayloadType          = "application/vnd.skgate.status.v1+json"
	StatusSchemaVersion        = "skgate.status/v1"
	ConsumptionPayloadType     = "application/vnd.skgate.consumption.v1+json"
	ConsumptionSchemaVersion   = "skgate.consumption/v1"

	// MaxAuthorizationLifetime is the longest validity of an execution authorization (verifiers enforce the same bound).
	MaxAuthorizationLifetime = time.Hour
	// MaxAuthorizationUses is the largest counted use an authorization may grant.
	MaxAuthorizationUses = 10
	// StatusFreshness is how long a signed status answer may be older than the moment the verifier received it.
	StatusFreshness = 30 * time.Second
)

// AuthorizationPayload is the signed content of an execution authorization.
type AuthorizationPayload struct {
	SchemaVersion   string `json:"schema_version"`
	AuthorizationID string `json:"authorization_id"`
	DecisionID      string `json:"decision_id"`
	Audience        string `json:"audience"`
	Environment     string `json:"environment"`
	Tenant          string `json:"tenant,omitempty"`
	// ArtifactDigest is what skrun binds: the digest of the directory it runs. With skil evidence that carries subject.tree_digest it is the tree
	// digest and PackageDigest is the digest of the package archive the decision was admitted for.
	ArtifactDigest string `json:"artifact_digest"`
	PackageDigest  string `json:"package_digest,omitempty"`
	// ArtifactKind is "hook" when this authorizes the execution of a hook package and is OMITTED when it authorizes a skill. The runtime refuses
	// an authorization whose kind differs from what it is about to execute, in both directions.
	ArtifactKind  string        `json:"artifact_kind,omitempty"`
	PolicyDigest  string        `json:"policy_digest"`
	RunID         string        `json:"run_id"`
	TaskID        string        `json:"task_id,omitempty"`
	Commands      []string      `json:"commands"`
	MaxUses       int           `json:"max_uses"`
	IssuedAt      string        `json:"issued_at"`
	ExpiresAt     string        `json:"expires_at"`
	IssuedBy      string        `json:"issued_by"`
	KeyID         string        `json:"key_id"`
	RuntimePolicy RuntimePolicy `json:"runtime_policy"`
	// Executables pins each authorized command to the resolved binary skrun must execute (path, optional sha256). Sorted by command.
	Executables []ExecutablePin `json:"executables,omitempty"`
}

// ExecutablePin binds one authorized command (basename) to a resolved absolute binary path and, when known, its sha256 ("sha256:<hex>").
type ExecutablePin struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
}

// StatusPayload is the signed answer to a status query. It is bound to the decision, to the verifier's nonce and to the time it was made.
type StatusPayload struct {
	SchemaVersion  string `json:"schema_version"`
	DecisionID     string `json:"decision_id"`
	Status         string `json:"status"`
	Valid          bool   `json:"valid"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Environment    string `json:"environment,omitempty"`
	Nonce          string `json:"nonce"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	IssuedBy       string `json:"issued_by"`
	KeyID          string `json:"key_id"`
}

// ConsumptionPayload is the signed result of consuming an execution authorization for one run attempt.
type ConsumptionPayload struct {
	SchemaVersion   string `json:"schema_version"`
	AuthorizationID string `json:"authorization_id"`
	DecisionID      string `json:"decision_id"`
	RunID           string `json:"run_id"`
	AttemptID       string `json:"attempt_id"`
	ArtifactDigest  string `json:"artifact_digest"`
	Environment     string `json:"environment"`
	UseNumber       int    `json:"use_number"`
	MaxUses         int    `json:"max_uses"`
	// Replay is true when this attempt had already been consumed and the same result is returned (idempotent retry).
	Replay     bool   `json:"replay"`
	ConsumedAt string `json:"consumed_at"`
	IssuedAt   string `json:"issued_at"`
	IssuedBy   string `json:"issued_by"`
	KeyID      string `json:"key_id"`
}

// SignPayload signs v (a JSON-marshalable payload) as a DSSE envelope of the given payload type with the decision key.
func (s *Signer) SignPayload(payloadType string, v any) (attestation.DSSEEnvelope, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return attestation.DSSEEnvelope{}, err
	}
	sig, err := s.signMessage(attestation.PAE(payloadType, raw))
	if err != nil {
		return attestation.DSSEEnvelope{}, err
	}
	return attestation.DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(raw),
		Signatures:  []attestation.DSSESignature{{KeyID: s.keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// SignAuthorization stamps issuer and key id and signs an execution authorization.
func (s *Signer) SignAuthorization(p AuthorizationPayload) (attestation.DSSEEnvelope, error) {
	p.SchemaVersion, p.IssuedBy, p.KeyID = AuthorizationSchemaVersion, s.issuer, s.keyID
	if p.Audience == "" {
		p.Audience = AudienceSkrun
	}
	return s.SignPayload(AuthorizationPayloadType, p)
}

// SignStatus stamps issuer and key id and signs a status answer.
func (s *Signer) SignStatus(p StatusPayload) (attestation.DSSEEnvelope, error) {
	p.SchemaVersion, p.IssuedBy, p.KeyID = StatusSchemaVersion, s.issuer, s.keyID
	return s.SignPayload(StatusPayloadType, p)
}

// SignConsumption stamps issuer and key id and signs a consumption result.
func (s *Signer) SignConsumption(p ConsumptionPayload) (attestation.DSSEEnvelope, error) {
	p.SchemaVersion, p.IssuedBy, p.KeyID = ConsumptionSchemaVersion, s.issuer, s.keyID
	return s.SignPayload(ConsumptionPayloadType, p)
}

// VerifyEnvelope checks the signature over the raw payload bytes with pub and the payload type, then decodes the payload strictly into out.
func VerifyEnvelope(env attestation.DSSEEnvelope, payloadType string, pub ed25519.PublicKey, out any) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no decision public key")
	}
	if env.PayloadType != payloadType {
		return fmt.Errorf("payloadType %q is not %q", env.PayloadType, payloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return errors.New("payload is not canonical base64")
	}
	ok := false
	for _, se := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(se.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, attestation.PAE(payloadType, raw), sig) {
			ok = true
			break
		}
	}
	if !ok {
		return errors.New("no valid signature")
	}
	if err := attestation.RejectDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	return nil
}
